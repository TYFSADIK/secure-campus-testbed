"""The renderer: model consistency, the firewall it writes, the expected matrix."""
import ipaddress
import json

import render


def model():
    c, p, r = render.load()
    return render.Model(c, p, r)


def test_campus_model_has_no_errors():
    assert model().errors == []


def test_device_vlans_are_per_building():
    m = model()
    assert m.vlan_ids["BMS"] == [61, 62, 63]
    assert m.vlan_ids["PHYSEC"] == [71, 72, 73]
    assert m.vlans[73]["building"] == "B3"


def test_every_endpoint_lands_in_its_vlan_subnet():
    m = model()
    for name, e in m.endpoints.items():
        if e["ip"]:
            assert ipaddress.ip_address(e["ip"]) in ipaddress.ip_network(m.vlans[e["vlan"]]["subnet"]), name


def test_people_get_department_vlans_and_devices_their_asset_vlan():
    m = model()
    assert m.endpoints["ops-1"]["vlan"] == 30
    assert m.endpoints["clinic-1"]["vlan"] == 40
    assert m.endpoints["door-b3"]["vlan"] == 73      # PHYSEC in B3
    assert m.endpoints["fridge-b3"]["vlan"] == 63    # BMS in B3
    assert m.endpoints["guest-1"]["vlan"] == 80
    assert m.endpoints["rogue"]["vlan"] == 999


def test_quarantine_is_never_routed():
    nft = render.render_nft(model())
    assert 'iifname "br0.999" drop' in nft
    assert "br0.999" not in nft.split("set lan_if")[1].split("}")[0]


def test_firewall_default_deny_and_logged():
    nft = render.render_nft(model())
    assert "chain forward {\n    type filter hook forward priority 0; policy drop;" in nft
    assert 'log group 1 prefix "kp-forward-drop "' in nft


def test_guest_only_reaches_the_internet():
    m = model()
    guest = [r for r in m.rules if r["src"] == "GUEST"]
    assert guest and all(r["kind"] == "internet" for r in guest)


def test_contractor_vpn_only_reaches_bms():
    m = model()
    rules = [r for r in m.rules if r["src"] == "vpn:bms-contractor"]
    assert {r["name"] for r in rules} == {"BMS-B1", "BMS-B2", "BMS-B3"}


def test_expected_matrix_matches_policy_examples():
    probes = {(p["from"], p["target"], p["port"]): p["expect"] for p in render.expected_matrix(model())}
    assert probes[("staff-1", "campus-ops https", 443)] == "allow"
    assert probes[("staff-1", "db postgres", 5432)] == "deny"
    assert probes[("ops-1", "internet https", 443)] == "deny"       # OPS has no internet
    assert probes[("clinic-1", "internet https", 443)] == "allow"   # HEALTH: HTTPS only
    assert probes[("clinic-1", "internet ssh", 22)] == "deny"
    assert probes[("guest-1", "campus-ops https", 443)] == "deny"
    assert probes[("vpn-admin", "radius-1 ssh", 22)] == "allow"
    assert all(v == "deny" for (src, _, _), v in probes.items() if src == "rogue")


def test_mab_entries_are_bound_to_their_port():
    auth, _ = render.render_radius(model(), {"radius": "s", **{f"user:{u}": "p" for u in render.load()[0]["people"]}})
    meter = render.mac_for("meter-b3").replace(":", "")
    line = next(l for l in auth.splitlines() if l.startswith(meter))
    assert 'NAS-Identifier == "sw-b3:p4"' in line


def test_disabled_person_is_rejected_by_radius():
    auth, _ = render.render_radius(model(), {"radius": "s", **{f"user:{u}": "p" for u in render.load()[0]["people"]}})
    assert "former.emp Auth-Type := Reject" in auth


def test_register_coverage_lists_real_register_numbers():
    _, _, reg = render.load()
    nums = [x["dcb"] for x in reg["primary"] + reg["network_and_access"]] + \
        [x["dcb"] for v in reg["by_profile"].values() for x in v]
    assert 89 in nums and len(nums) == len(set(nums))
    profiles = render.load()[1]["profiles"]
    assert set(reg["by_profile"]) <= set(profiles)
