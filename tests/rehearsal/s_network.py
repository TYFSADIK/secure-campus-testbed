"""Network scenarios: 802.1X and MAB, segmentation matrix, VPN groups, switch hardening."""
from __future__ import annotations

import json
import time

from lab import MODEL, BUILD, SECRETS, Report, ip_of, nac_state, port_of, put, sh, wait, wazuh_alerts, api

WPA = """ctrl_interface=/run/wpa_supplicant
ap_scan=0
network={{
  key_mgmt=IEEE8021X
  eap=PEAP
  identity="{user}"
  password="{pw}"
  ca_cert="/etc/campus/ca.crt"
  domain_match="radius.kp.campus.test"
  phase2="auth=MSCHAPV2"
  eapol_flags=0
}}
"""


def relogin(node: str, user: str, pw: str):
    put(node, "/etc/campus/wpa.conf", WPA.format(user=user, pw=pw))
    sh(node, "supervisorctl restart wpa >/dev/null")


def restore_login(node: str):
    e = MODEL["endpoints"][node]
    relogin(node, e["user"], SECRETS["user:" + e["user"]])


def port_vlan(endpoint: str):
    return nac_state()[port_of(endpoint)]["vlan"]


def flush_quarantine():
    for c in ("core-a", "core-b"):
        sh(c, "nft flush set inet campus quarantine; rm -rf /var/lib/campus/released")


# --------------------------------------------------------------------------- NAC
def baseline_ok():
    st = nac_state()
    return all(st[f"{e['switch']}:{e['port']}"]["vlan"] == e["vlan"] for e in MODEL["endpoints"].values())


def nac(r: Report):
    _, t = wait(baseline_ok, 120, every=2)
    r.metric("wait_for_baseline_s", round(t, 1))
    st = nac_state()
    wrong = []
    for ep, e in MODEL["endpoints"].items():
        got = st[f"{e['switch']}:{e['port']}"]["vlan"]
        if got != e["vlan"]:
            wrong.append(f"{ep}: VLAN {got}, expected {e['vlan']}")
    r.check(f"every port in its expected VLAN ({len(MODEL['endpoints'])} ports: 802.1X, MAB, guest, quarantine, static)",
            not wrong, wrong)
    methods = {}
    for d in st.values():
        methods[d["method"] or "quarantine"] = methods.get(d["method"] or "quarantine", 0) + 1
    r.metric("ports_by_method", methods)
    bad_ip = []
    for ep, e in MODEL["endpoints"].items():
        if e.get("reserved") and e["ip"]:
            got = ip_of(ep)
            if got != e["ip"]:
                bad_ip.append(f"{ep}: {got} (want {e['ip']})")
    r.check("every 802.1X and MAB endpoint got its reserved DHCP address in that VLAN", not bad_ip, bad_ip)
    r.check("guest on the lobby port got a GUEST pool address", (ip_of("guest-1") or "").startswith("10.60.80."),
            ip_of("guest-1"))
    r.check("the unknown device has no address (quarantine VLAN has no DHCP or gateway)", ip_of("rogue") is None)

    # wrong password -> quarantine; right password -> back, timed
    relogin("clinic-1", "s.nguyen", "not-the-password")
    v, t = wait(lambda: port_vlan("clinic-1") == 999, 20)
    r.check("wrong 802.1X password: port drops to quarantine", v, port_vlan("clinic-1"))
    t0 = time.time()
    restore_login("clinic-1")
    _, t_auth = wait(lambda: port_vlan("clinic-1") == 40, 90)
    _, t_ip = wait(lambda: ip_of("clinic-1") == "10.60.40.51", 60)
    r.check("correct password: back in HEALTH (VLAN 40) with its address", port_vlan("clinic-1") == 40 and ip_of("clinic-1"))
    r.metric("dot1x_time_to_vlan_s", round(t_auth, 2))
    r.metric("dot1x_time_to_address_s", round(time.time() - t0, 2))

    # disabled account
    relogin("staff-1", "former.emp", SECRETS["user:former.emp"])
    v, _ = wait(lambda: port_vlan("staff-1") == 999, 20)
    _, out = sh("radius-1", "tail -20 /var/log/campus/radius.json; tail -20 /dev/null")
    _, out2 = sh("radius-2", "tail -20 /var/log/campus/radius.json")
    r.check("disabled account (former.emp) is rejected by RADIUS", v and '"user":"former.emp"' in out + out2 and
            '"result":"reject"' in out + out2)
    restore_login("staff-1")
    wait(lambda: port_vlan("staff-1") == 20, 90)

    # the VLAN follows the person, not the port
    relogin("lab-1", "j.tremblay", SECRETS["user:j.tremblay"])
    v, t = wait(lambda: port_vlan("lab-1") == 30, 90)
    r.metric("dot1x_login_to_vlan_s", round(t, 2))
    r.check("j.tremblay logging in on the lab port (sw-b3 p2) gets OPS, VLAN 30: the VLAN follows the user", v,
            port_vlan("lab-1"))
    restore_login("lab-1")
    v, _ = wait(lambda: port_vlan("lab-1") == 50, 90)
    r.check("lab port returns to LAB (VLAN 50) when r.chen logs back in", v)

    # cloned MAC on the same switch -> duplicate MAC alarm, newer port quarantined
    t_spoof = time.time()
    door_mac = MODEL["endpoints"]["door-b2"]["mac"]
    sh("rogue", f"ip link set eth1 down; ip link set eth1 address {door_mac}; ip link set eth1 up; "
                f"(for i in 1 2 3 4 5 6; do arping -c1 -I eth1 10.60.72.1 >/dev/null 2>&1; sleep 1; done) &")
    ev, t = wait(lambda: any(json.loads(l).get("event") == "duplicate_mac" and json.loads(l).get("mac") == door_mac
                             for l in sh("sw-b2", "tail -30 /var/log/campus/nac.jsonl")[1].splitlines()), 30)
    r.check("rogue cloning the door controller's MAC on sw-b2: duplicate MAC detected", ev)
    r.metric("duplicate_mac_detect_s", round(t, 2))
    r.check("the rogue's port stays in quarantine", port_vlan("rogue") == 999, port_vlan("rogue"))
    r.check("the real door controller keeps its PHYSEC VLAN", port_vlan("door-b2") == 72, port_vlan("door-b2"))
    al, _ = wait(lambda: wazuh_alerts(t_spoof, {"100104"}), 30)
    r.check("Wazuh raises rule 100104 (level 12, MAC spoofing)", al)
    # cloned MAC of a device on another switch -> MAB is bound to the port, rejected
    meter_mac = MODEL["endpoints"]["meter-b3"]["mac"]
    sh("rogue", f"ip link set eth1 down; ip link set eth1 address {meter_mac}; ip link set eth1 up; "
                f"(for i in $(seq 1 12); do arping -c1 -I eth1 10.60.63.1 >/dev/null 2>&1; sleep 1; done) &")
    time.sleep(14)
    _, rl = sh("radius-1", f"grep -i '{meter_mac.replace(':', '-')}' /var/log/campus/radius.json | tail -2")
    _, rl2 = sh("radius-2", f"grep -i '{meter_mac.replace(':', '-')}' /var/log/campus/radius.json | tail -2")
    r.check("rogue cloning the B3 meter's MAC on a B2 port: MAB rejected (entry bound to sw-b3:p4)",
            port_vlan("rogue") == 999 and "sw-b2:p5" in rl + rl2 and "reject" in rl + rl2, (rl + rl2)[-300:])
    r.check("the real meter is unaffected", port_vlan("meter-b3") == 63)
    sh("rogue", f"ip link set eth1 down; ip link set eth1 address {MODEL['endpoints']['rogue']['mac']}; ip link set eth1 up")

    # RADIUS failover and fail-closed
    sh("radius-1", "supervisorctl stop radius")
    t0 = time.time()
    restore_login("ops-1")
    v, t = wait(lambda: port_vlan("ops-1") == 30 and nac_state()[port_of("ops-1")]["since"] > t0, 60)
    r.check("radius-1 down: ops-1 re-authenticates through radius-2", v)
    r.metric("radius_failover_auth_s", round(t, 2))
    sh("radius-2", "supervisorctl stop radius")
    relogin("lab-1", "r.chen", SECRETS["user:r.chen"])
    v, t = wait(lambda: port_vlan("lab-1") == 999, 90)
    r.check("both RADIUS servers down: a new login fails closed (quarantine)", v, port_vlan("lab-1"))
    r.metric("no_radius_to_quarantine_s", round(t, 1))
    r.check("both down: already-authorised ports keep their VLAN (staff-1 still STAFF)", port_vlan("staff-1") == 20)
    rc, _ = sh("staff-1", "python3 /opt/campus/probe.py matrix <<< '[{\"ip\":\"10.60.100.10\",\"proto\":\"tcp\",\"port\":443}]' | grep -q allow")
    r.check("both down: staff-1 still reaches campus-ops", rc == 0)
    sh("radius-1", "supervisorctl start radius")
    sh("radius-2", "supervisorctl start radius")
    restore_login("lab-1")
    v, t = wait(lambda: port_vlan("lab-1") == 50, 120)
    r.check("RADIUS back: lab-1 authorised again", v)
    r.metric("recovery_after_radius_back_s", round(t, 2))
    restore_login("ops-1")

    # BPDU guard: a rogue switch claiming root (priority 0) on an access port is shut out
    sh("rogue", "ip link add brx type bridge stp_state 1 priority 0 && ip link set eth1 master brx && ip link set brx up")
    time.sleep(6)
    _, st = sh("sw-b2", "bridge -d link show dev p5 | grep -o 'state [a-z]*' | head -1")
    _, root = sh("sw-b1", "bridge -d link show dev u1 | grep -o 'state [a-z]*' | head -1")
    r.check("rogue bridge claiming STP root on sw-b2 p5: BPDU guard disables the port", "disabled" in st, st)
    r.check("the campus root bridge is unchanged (sw-b1 still forwards to core-a)", "forwarding" in root, root)
    sh("rogue", "ip link set eth1 nomaster; ip link del brx")
    sh("sw-b2", "ip link set p5 down; ip link set p5 up")


# --------------------------------------------------------------------------- segmentation
def segmentation(r: Report):
    probes = json.loads((BUILD / "expected-matrix.json").read_text())
    flush_quarantine()
    # the rogue gives itself an OPS address: with no VLAN it still must reach nothing
    sh("rogue", "ip addr replace 10.60.30.250/24 dev eth1; ip route replace default via 10.60.30.1")
    by_src: dict[str, list] = {}
    for p in probes:
        by_src.setdefault(p["from"], []).append(p)
    results, t0 = [], time.time()
    # every source's allowed flows first, then the blocked ones: probing blocked admin and
    # database ports trips the IDS, and Wazuh quarantines the prober (which is the point)
    for phase in ("allow", "deny"):
        for src, ps in by_src.items():
            part = [p for p in ps if p["expect"] == phase]
            if part:
                _, out = sh(src, f"python3 /opt/campus/probe.py matrix <<'EOF'\n{json.dumps(part)}\nEOF", timeout=120)
                results += json.loads(out.splitlines()[-1])
    took = time.time() - t0
    bad = [f"{x['from']} -> {x['target']} {x['proto']}/{x['port']}: expected {x['expect']}, got {x['got']}"
           for x in results if (x["got"] == "allow") != (x["expect"] == "allow")]
    n_allow = sum(x["expect"] == "allow" for x in results)
    r.check(f"segmentation matrix: {len(results)} probes from {len(by_src)} sources "
            f"({n_allow} should pass, {len(results) - n_allow} should be blocked)", not bad, bad[:20])
    r.metric("matrix_probes", len(results))
    r.metric("matrix_mismatches", len(bad))
    r.metric("matrix_seconds", round(took, 1))
    (r.raw_dir / "matrix.json").write_text(json.dumps(results, indent=1))
    time.sleep(10)
    _, q = sh("core-a", "nft -j list set inet campus quarantine | jq '[.nftables[].set.elem[]?] | length'")
    r.metric("sources_quarantined_by_the_ids_during_the_matrix", int(q or 0))
    r.note("Probing blocked admin and database ports from device VLANs and workstations trips Suricata; "
           "Wazuh then quarantines the prober at both cores. The matrix runs allowed flows first for that reason.")
    sh("rogue", "ip addr flush dev eth1; ip route flush dev eth1")
    flush_quarantine()
    # isolated device ports: two PHYSEC devices on one switch cannot talk to each other
    cam = MODEL["endpoints"]["cam-b1"]["ip"]
    rc, out = sh("door-b1", f"python3 /opt/campus/probe.py matrix <<< '[{{\"ip\":\"{cam}\",\"proto\":\"tcp\",\"port\":443}}]'")
    r.check("port isolation: door-b1 cannot reach cam-b1 although both are in PHYSEC-B1 on sw-b1",
            '"got": "deny"' in out, out)
    # drops are logged at the core
    _, n = sh("core-a", "wc -l < /var/log/campus/firewall.json")
    r.check("dropped flows are logged as JSON at the core (NFLOG to ulogd)", int(n or 0) > 0, n)
    flush_quarantine()


# --------------------------------------------------------------------------- VPN
def vpn(r: Report):
    for peer in MODEL["vpn"]["peers"]:
        _, out = sh(peer, "wg show wg0 latest-handshakes | awk '{print $2}'")
        age = time.time() - int(out or 0)
        r.check(f"{peer}: WireGuard handshake with the core in the last 3 minutes", age < 180, int(age))
        _, ep = sh(peer, "wg show wg0 endpoints | awk '{print $2}'")
        r.check(f"{peer}: still talking to the shared WAN address, so it follows a core failover",
                ep == f'{MODEL["core"]["wan"]["vip"]}:{MODEL["vpn"]["port"]}', ep)
    for core in ("core-a", "core-b"):
        _, out = sh(core, "wg show wg0 latest-handshakes | awk '$2>0' | wc -l")
        r.metric(f"{core}_active_vpn_peers", int(out))
    # the contractor's legitimate access: Modbus to the B1 air handler
    hvac = MODEL["endpoints"]["hvac-b1"]["ip"]
    t0 = time.time()
    code = ("import socket,struct;s=socket.create_connection(('%s',502),3);"
            "s.send(struct.pack('!HHHBBHH',1,0,6,1,3,0,1));print(s.recv(64).hex());"
            "s.send(struct.pack('!HHHBBHH',2,0,6,1,6,0,230));print(s.recv(64).hex())" % hvac)
    rc, out = sh("vpn-contractor", f"python3 -c \"{code}\"")
    r.check("bms-contractor over VPN: Modbus read and setpoint write to the B1 air handler work", rc == 0 and
            len(out.splitlines()) == 2, out)
    al, t = wait(lambda: wazuh_alerts(t0, {"100141"}), 40)
    r.check("the Modbus write is still seen: Suricata 9100006 -> Wazuh 100141 (level 8)", al and any(
        "Modbus" in a["rule"]["description"] for a in al))
    rc, out = sh("vpn-contractor", "python3 /opt/campus/probe.py matrix <<< "
                                   "'[{\"ip\":\"10.60.20.51\",\"proto\":\"tcp\",\"port\":22},{\"ip\":\"10.60.100.10\",\"proto\":\"tcp\",\"port\":443}]'")
    r.check("bms-contractor cannot reach staff workstations or campus-ops", out.count('"deny"') == 2, out)
