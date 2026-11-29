#!/usr/bin/env python3
"""Render every lab configuration from campus/*.yaml.

    python3 tools/render.py                 # writes build/
    python3 tools/render.py --check         # render to a temp dir and fail on errors only

Outputs (all under build/):
  model.json                resolved model: addresses, MACs, ports, expected VLANs
  expected-matrix.json      every probe the segmentation test runs, with the expected result
  core/nftables.nft         core firewall (rehearsal), same on both cores
  opnsense/config.xml       the same campus for an OPNsense pair (Proxmox build)
  radius/authorize          FreeRADIUS users (802.1X) and MAB entries
  radius/clients.conf       the switches as RADIUS clients
  wazuh/*.xml               Wazuh decoders and rules
  suricata/campus.rules     campus IDS rules
  clab/campus.clab.yml      containerlab topology
  ansible/inventory.yml     Ansible inventory with every host's variables
  docs/policy-matrix.md     the policy as a table (copied into docs/)
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import secrets as pysecrets
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
CAMPUS = ROOT / "campus"

# Per-building device VLANs: the campus-wide name expands to one VLAN per building,
# so devices in different buildings can only meet through the core firewall.
PER_BUILDING = {"BMS": 60, "PHYSEC": 70}


def load():
    c = yaml.safe_load((CAMPUS / "campus.yaml").read_text())
    p = yaml.safe_load((CAMPUS / "profiles.yaml").read_text())
    r = yaml.safe_load((CAMPUS / "register-coverage.yaml").read_text())
    return c, p, r


def mac_for(name: str) -> str:
    """Stable, locally administered unicast MAC for a lab interface."""
    h = hashlib.sha256(f"kp-campus/{name}".encode()).digest()
    return "02:4b:50:" + ":".join(f"{b:02x}" for b in h[:3])


# ---------------------------------------------------------------- secrets
def load_secrets(path: Path, names: list[str], wg_names: list[str]) -> dict:
    """Generate once, keep in .secrets/ (git-ignored). Lab-only values."""
    data = json.loads(path.read_text()) if path.exists() else {}
    changed = False
    for n in names:
        if n not in data:
            data[n] = pysecrets.token_urlsafe(18)
            changed = True
    wg = data.setdefault("wireguard", {})
    for n in wg_names:
        if n not in wg:
            wg[n] = wg_keypair()
            changed = True
    if changed:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2) + "\n")
        os.chmod(path, 0o600)
    return data


def wg_keypair() -> dict:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    import base64

    k = X25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                           serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"private": base64.b64encode(priv).decode(), "public": base64.b64encode(pub).decode()}


# ---------------------------------------------------------------- model
class Model:
    def __init__(self, campus, profiles, register):
        self.c, self.p, self.r = campus, profiles, register
        self.errors: list[str] = []
        self.vlans: dict[int, dict] = {}
        self.vlan_ids: dict[str, list[int]] = {}
        self.zone_building: dict[str, str] = {}
        self.zones: dict[str, dict] = {}
        for b, bd in campus["buildings"].items():
            for z, zd in bd["zones"].items():
                self.zone_building[z] = b
                self.zones[z] = {**zd, "building": b}
                if zd["profile"] not in profiles["profiles"]:
                    self.err(f"zone {z}: unknown profile {zd['profile']}")
        self._vlans()
        self.assets = self._assets()
        self.endpoints: dict[str, dict] = {}
        self.switches: dict[str, dict] = {}
        self._switches()
        self._vpn()
        self.rules = self._policy()

    def err(self, m):
        self.errors.append(m)

    # VLANs and gateways
    def _vlans(self):
        buildings = sorted(self.c["buildings"])
        for vid, v in self.c["vlans"].items():
            vid = int(vid)
            name = v["name"]
            if name in PER_BUILDING:
                base = PER_BUILDING[name]
                if vid != base:
                    self.err(f"VLAN {name} must be declared as {base}")
                net = ipaddress.ip_network(v["subnet"])
                for i, b in enumerate(buildings, start=1):
                    sub = ipaddress.ip_network(f"10.60.{base + i}.0/24")
                    if not sub.subnet_of(ipaddress.ip_network(self.c["campus"]["supernet"])):
                        self.err(f"{sub} outside supernet")
                    self._add_vlan(base + i, f"{name}-{b}", name, str(sub), v["purpose"] + f" ({b})", b)
                self.vlan_ids[name] = [base + i for i in range(1, len(buildings) + 1)]
                del net
            else:
                self._add_vlan(vid, name, name, v["subnet"], v["purpose"], None)
                self.vlan_ids[name] = [vid]

    def _add_vlan(self, vid, label, role, subnet, purpose, building):
        d = {"id": vid, "name": label, "role": role, "subnet": subnet, "purpose": purpose,
             "building": building}
        if subnet:
            n = ipaddress.ip_network(subnet)
            hosts = list(n.hosts())
            d.update(gw=str(hosts[0]), core_a=str(hosts[1]), core_b=str(hosts[2]),
                     prefix=n.prefixlen, dhcp_a=[str(hosts[99]), str(hosts[148])],
                     dhcp_b=[str(hosts[149]), str(hosts[198])])
        self.vlans[vid] = d

    def vlan_for(self, role: str, building: str | None) -> int:
        ids = self.vlan_ids[role]
        if len(ids) == 1:
            return ids[0]
        return next(v for v in ids if self.vlans[v]["building"] == building)

    # Assets: facility assets + networked devices + network gear and servers
    def _assets(self):
        out = {}
        for a in self.p["assets"]:
            out[a["id"]] = {**a, "networked": False, "criticality": a.get("criticality", "normal")}
        for aid, d in self.p["devices"].items():
            out[aid] = {"id": aid, **d, "networked": True, "criticality": d.get("criticality", "normal")}
        for sw, sd in self.c["switches"].items():
            zone = next(iter(self.c["buildings"][sd["building"]]["zones"]))
            out[f"KP-{sd['building']}-SW-01"] = {"id": f"KP-{sd['building']}-SW-01", "type": "switch",
                                                  "zone": zone, "networked": True, "criticality": "high",
                                                  "hostname": sw}
        for i, core in enumerate(self.c["core"]["nodes"], start=1):
            out[f"KP-B1-CORE-0{i}"] = {"id": f"KP-B1-CORE-0{i}", "type": "core-firewall", "zone": "B1-CIS",
                                       "networked": True, "criticality": "high", "hostname": core}
        for z in self.zones:
            if z not in {a["zone"] for a in out.values()}:
                pass
        for a in out.values():
            if a["zone"] not in self.zones:
                self.err(f"asset {a['id']}: unknown zone {a['zone']}")
        return out

    # Switches, ports, endpoints
    def _switches(self):
        people = self.c["people"]
        idx: dict[int, int] = {}
        for sw, sd in self.c["switches"].items():
            b = sd["building"]
            ports = {}
            for p, pd in sd["ports"].items():
                ep = pd["connects"]
                e = self.c["endpoints"].get(ep)
                if e is None:
                    self.err(f"{sw}:{p} connects unknown endpoint {ep}")
                    continue
                if self.zone_building.get(pd["zone"]) != b:
                    self.err(f"{sw}:{p}: zone {pd['zone']} is not in {b}")
                expected_vlan = None
                if pd["mode"] == "static":
                    expected_vlan = pd["vlan"]
                elif e.get("auth") == "dot1x":
                    dept = people[e["user"]]["dept"]
                    expected_vlan = self.vlan_for(dept, b)
                elif e.get("auth") == "mab":
                    dev = self.p["devices"].get(e["asset"])
                    if dev is None:
                        self.err(f"{ep}: asset {e['asset']} not in profiles.devices")
                        continue
                    if self.zone_building[dev["zone"]] != b:
                        self.err(f"{ep}: asset zone {dev['zone']} not in switch building {b}")
                    expected_vlan = self.vlan_for(dev["vlan"], b)
                else:
                    expected_vlan = self.vlan_for("GUEST", b) if pd["mode"] == "dot1x-guest" else 999
                v = self.vlans[expected_vlan]
                if e.get("address"):
                    ip = e["address"]
                    if ipaddress.ip_address(ip) not in ipaddress.ip_network(v["subnet"]):
                        self.err(f"{ep}: {ip} not in VLAN {expected_vlan}")
                elif v.get("subnet"):
                    idx[expected_vlan] = idx.get(expected_vlan, 0) + 1
                    ip = str(ipaddress.ip_network(v["subnet"])[50 + idx[expected_vlan]])
                else:
                    ip = None
                isolated = e["kind"] == "device"
                ports[p] = {**pd, "endpoint": ep, "isolated": isolated, "expected_vlan": expected_vlan}
                self.endpoints[ep] = {**e, "name": ep, "switch": sw, "port": p, "building": b,
                                      "zone": pd["zone"], "mac": mac_for(ep), "vlan": expected_vlan,
                                      "ip": ip, "prefix": v.get("prefix"), "gw": v.get("gw"),
                                      "static": pd["mode"] == "static",
                                      "reserved": e.get("auth") in ("dot1x", "mab")}
            self.switches[sw] = {**sd, "name": sw, "ports": ports}

    def _vpn(self):
        v = self.c["vpn"]
        for name, pd in v["peers"].items():
            g = v["groups"][pd["group"]]
            if ipaddress.ip_address(pd["address"]) not in ipaddress.ip_network(g["range"]):
                self.err(f"VPN peer {name} outside its group range")

    # Policy expansion
    def src_of(self, name: str):
        """-> list of (iifname, cidr, label)."""
        if name.startswith("vpn:"):
            g = name[4:]
            return [("wg0", self.c["vpn"]["groups"][g]["range"], name)]
        if name not in self.vlan_ids:
            self.err(f"policy: unknown source {name}")
            return []
        return [(f"br0.{v}", self.vlans[v]["subnet"], self.vlans[v]["name"]) for v in self.vlan_ids[name]]

    def _policy(self):
        rules = []
        svc = self.c["services"]
        for i, r in enumerate(self.c["policy"]):
            srcs = self.src_of(r["from"])
            ports = r.get("ports")
            dsts = []
            if r["to"] == "services":
                for s in r["services"]:
                    if s not in svc:
                        self.err(f"policy {i}: unknown service {s}")
                        continue
                    sp = ports or svc[s]["ports"]
                    dsts.append({"kind": "service", "name": s, "cidr": svc[s]["address"] + "/32",
                                 "ports": sp, "local": s == "dns"})
            elif r["to"] == "internet":
                dsts.append({"kind": "internet", "name": "internet", "cidr": None, "ports": ports,
                             "local": False})
            else:
                for vid in self.vlan_ids.get(r["to"], []):
                    dsts.append({"kind": "vlan", "name": self.vlans[vid]["name"],
                                 "cidr": self.vlans[vid]["subnet"], "ports": ports, "local": False})
                if r["to"] not in self.vlan_ids:
                    self.err(f"policy {i}: unknown destination {r['to']}")
            for iif, cidr, label in srcs:
                for d in dsts:
                    rules.append({"src": label, "iif": iif, "saddr": cidr, **d, "note": r.get("note", ""),
                                  "rule": i})
        return rules

    def to_json(self):
        return {
            "campus": self.c["campus"],
            "buildings": {b: {"name": d["name"]} for b, d in self.c["buildings"].items()}, "vlans": {str(k): v for k, v in sorted(self.vlans.items())},
            "vlan_ids": self.vlan_ids, "zones": self.zones, "assets": self.assets,
            "switches": self.switches, "endpoints": self.endpoints, "people": self.c["people"],
            "core": self.c["core"], "vpn": self.c["vpn"], "services": self.c["services"],
            "rules": self.rules, "profiles": self.p["profiles"],
        }


# ---------------------------------------------------------------- nftables
def port_match(ports):
    """['tcp/443','udp/53'] -> [('tcp', '{ 443 }'), ...]; 'any' -> [(None, None)]."""
    if not ports or ports == ["any"]:
        return [(None, None)]
    by = {}
    for p in ports:
        proto, num = p.split("/")
        by.setdefault(proto, []).append(int(num))
    return [(proto, "{ " + ", ".join(str(n) for n in sorted(set(nums))) + " }") for proto, nums in by.items()]


def render_nft(m: Model) -> str:
    vl = [v for v in m.vlans.values() if v.get("subnet")]
    lines = [
        "#!/usr/sbin/nft -f",
        "# Kestrel Point core firewall, rendered by tools/render.py from campus/campus.yaml.",
        "# Same ruleset on core-a and core-b. Default deny; every allowed flow is listed.",
        "flush ruleset",
        "",
        "table inet campus {",
        "  set quarantine {",
        "    type ipv4_addr; flags timeout; comment \"addresses blocked by Wazuh active response\"",
        "  }",
        "  set lan_if { type ifname; elements = { " + ", ".join(f'"br0.{v["id"]}"' for v in vl) + " } }",
        "",
        "  chain input {",
        "    type filter hook input priority 0; policy drop;",
        "    ct state established,related accept",
        "    ct state invalid drop",
        "    iif lo accept",
        "    ip saddr @quarantine drop",
        "    ip protocol vrrp iifname @lan_if accept",
        "    ip protocol vrrp iifname \"wan\" accept",
        "    iifname @lan_if ip protocol icmp icmp type { echo-request } limit rate 20/second accept",
        "    iifname @lan_if udp sport 68 udp dport 67 accept",
        "    iifname \"wan\" udp dport %d accept" % m.c["vpn"]["port"],
        "    iifname \"wg0\" ip protocol icmp icmp type { echo-request } accept",
        "    iifname \"br0.100\" ip saddr " + m.c["services"]["wazuh"]["address"] + " accept",
        "    iifname \"br0.10\" ip saddr 10.60.10.0/24 tcp dport 22 accept",
        "    iifname \"wg0\" ip saddr " + m.c["vpn"]["groups"]["netadmin"]["range"] + " tcp dport 22 accept",
    ]
    for r in m.rules:
        if not r["local"]:
            continue
        for proto, nums in port_match(r["ports"]):
            lines.append(f'    iifname "{r["iif"]}" ip saddr {r["saddr"]} ip daddr {r["cidr"]} '
                         f'{proto} dport {nums} accept comment "{r["src"]} -> {r["name"]}"')
    lines += [
        '    log group 1 prefix "kp-input-drop " counter drop',
        "  }",
        "",
        "  chain forward {",
        "    type filter hook forward priority 0; policy drop;",
        "    ip saddr @quarantine counter drop",
        "    ip daddr @quarantine counter drop",
        "    ct state established,related accept",
        "    ct state invalid drop",
        "    iifname \"br0.999\" drop",
        "    tcp flags syn tcp option maxseg size set rt mtu",
    ]
    for r in m.rules:
        if r["local"]:
            continue
        for proto, nums in port_match(r["ports"]):
            dst = 'oifname "wan"' if r["kind"] == "internet" else f"ip daddr {r['cidr']}"
            pm = f" {proto} dport {nums}" if proto else ""
            lines.append(f'    iifname "{r["iif"]}" ip saddr {r["saddr"]} {dst}{pm} accept '
                         f'comment "{r["src"]} -> {r["name"]}"')
    lines += [
        '    log group 1 prefix "kp-forward-drop " counter drop',
        "  }",
        "",
        "  chain output {",
        "    type filter hook output priority 0; policy accept;",
        "  }",
        "",
        "  # WireGuard is kept out of conntrack and its replies always leave from the shared WAN",
        "  # address and port. Peers roam to the source of the server's packets: from a core's own",
        "  # address they would not follow a failover, and source NAT through conntrack can change",
        "  # the port when it clashes with the peer's own flow (both seen in the recovery tests).",
        "  chain wg_raw_in {",
        "    type filter hook prerouting priority raw; policy accept;",
        "    iifname \"wan\" udp dport %d notrack" % m.c["vpn"]["port"],
        "  }",
        "  chain wg_raw_out {",
        "    type filter hook output priority raw; policy accept;",
        "    oifname \"wan\" udp sport %d ip saddr set %s notrack" % (m.c["vpn"]["port"], m.c["core"]["wan"]["vip"]),
        "  }",
        "}",
        "",
        "table ip nat {",
        "  chain postrouting {",
        "    type nat hook postrouting priority 100; policy accept;",
        "    oifname \"wan\" ip saddr " + m.c["campus"]["supernet"] + " masquerade",
        "  }",
        "}",
        "",
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------- expected matrix
def expected_matrix(m: Model) -> list[dict]:
    """Probes for the segmentation test: from every client class to every target."""
    svc = m.c["services"]
    sources = {}
    for ep, e in m.endpoints.items():
        if e["kind"] in ("workstation", "visitor", "unknown") or e.get("auth") == "mab":
            role = m.vlans[e["vlan"]]["role"] if e["vlan"] != 999 else "QUARANTINE"
            sources.setdefault(f"{role}:{e['building']}", (ep, e["vlan"], m.vlans[e["vlan"]]["name"]))
    for peer, pd in m.c["vpn"]["peers"].items():
        sources[f"vpn:{pd['group']}"] = (peer, None, f"vpn:{pd['group']}")

    targets = [
        ("campus-ops https", svc["campus-ops"]["address"], "tcp", 443),
        ("db postgres", svc["db"]["address"], "tcp", 5432),
        ("wazuh agent port", svc["wazuh"]["address"], "tcp", 1514),
        ("radius-1 ssh", svc["radius-1"]["address"], "tcp", 22),
        ("dns", svc["dns"]["address"], "udp", 53),
        ("internet https", svc["internet-web"]["address"], "tcp", 443),
        ("internet ssh", svc["internet-web"]["address"], "tcp", 22),
    ]
    # one host in each VLAN that has one, on a port it listens on
    listeners = {
        "workstation": ("tcp", 22), "device": ("tcp", 443),
    }
    seen = set()
    for ep, e in m.endpoints.items():
        role = m.vlans[e["vlan"]]["role"] if e["vlan"] != 999 else None
        if not role or role in ("SERVERS",) or (role, e["building"]) in seen:
            continue
        if e["kind"] in listeners:
            seen.add((role, e["building"]))
            proto, port = listeners[e["kind"]]
            targets.append((f"{m.vlans[e['vlan']]['name']} host {ep}", e["ip"], proto, port))
            if e["kind"] == "device" and role == "BMS":
                targets.append((f"{m.vlans[e['vlan']]['name']} modbus {ep}", e["ip"], "tcp", 502))

    def allowed(src_label: str, src_vlan, dst_ip, proto, port):
        if src_vlan == 999:
            return False
        for r in m.rules:
            if r["src"] != src_label:
                continue
            if r["kind"] == "internet":
                ok_dst = not ipaddress.ip_address(dst_ip) in ipaddress.ip_network(m.c["campus"]["supernet"])
            else:
                ok_dst = ipaddress.ip_address(dst_ip) in ipaddress.ip_network(r["cidr"])
            if not ok_dst:
                continue
            for p in (r["ports"] or ["any"]):
                if p == "any" or p == f"{proto}/{port}":
                    return True
        # same subnet traffic never crosses the firewall
        if src_vlan and m.vlans[src_vlan].get("subnet") and \
                ipaddress.ip_address(dst_ip) in ipaddress.ip_network(m.vlans[src_vlan]["subnet"]):
            return None
        return False

    probes = []
    for cls, (ep, vid, label) in sorted(sources.items()):
        for tname, ip, proto, port in targets:
            if ep in m.endpoints and m.endpoints[ep]["ip"] == ip:
                continue
            if label.startswith("vpn:") and not ip.startswith("10.60."):
                continue  # split tunnel: a VPN user's internet traffic never enters the campus
            exp = allowed(label, vid, ip, proto, port)
            if exp is None:
                continue
            probes.append({"class": cls, "from": ep, "target": tname, "ip": ip, "proto": proto,
                           "port": port, "expect": "allow" if exp else "deny"})
    return probes


# ---------------------------------------------------------------- RADIUS
def render_radius(m: Model, sec: dict) -> tuple[str, str]:
    a = ["# FreeRADIUS users and MAB entries, rendered by tools/render.py. Lab credentials only.",
         "# 802.1X users get the VLAN of their department; MAB devices get the VLAN of their",
         "# asset record. A disabled person is rejected. Unknown MACs are rejected (the switch",
         "# then puts the port in quarantine, or GUEST on a lobby port). A MAB entry only",
         "# matches on the switch port the asset register puts the device on, so a cloned",
         "# MAC on any other port is rejected.", ""]
    for uid, p in m.c["people"].items():
        if p.get("status") == "disabled":
            a += [f'{uid} Auth-Type := Reject', '      Reply-Message = "account disabled"', ""]
            continue
        if p["dept"] == "none":
            continue
        vid = m.vlan_ids[p["dept"]][0]
        a += [f'{uid} Cleartext-Password := "{sec["user:" + uid]}"',
              f'      Tunnel-Type = VLAN, Tunnel-Medium-Type = IEEE-802, Tunnel-Private-Group-Id = "{vid}",',
              f'      Reply-Message = "{p["dept"]}"', ""]
    for ep, e in m.endpoints.items():
        if e.get("auth") != "mab":
            continue
        mac = e["mac"].replace(":", "").lower()
        a += [f'{mac} Cleartext-Password := "{mac}", Service-Type == Call-Check, NAS-Identifier == "{e["switch"]}:{e["port"]}"',
              f'      Tunnel-Type = VLAN, Tunnel-Medium-Type = IEEE-802, Tunnel-Private-Group-Id = "{e["vlan"]}",',
              f'      Reply-Message = "MAB {e["asset"]}"', ""]
    a += ["DEFAULT Auth-Type := Reject", '      Reply-Message = "unknown identity"', ""]
    cl = ["# RADIUS clients: the access switches (their management addresses).", ""]
    for sw, s in m.switches.items():
        cl += [f"client {sw} {{", f"  ipaddr = {s['mgmt']}", f"  secret = {sec['radius']}",
               "  require_message_authenticator = yes", f"  shortname = {sw}", "}", ""]
    return "\n".join(a), "\n".join(cl)


# ---------------------------------------------------------------- containerlab
def render_clab(m: Model, image: str, wazuh_image: str) -> dict:
    nodes, links = {}, []

    def node(name, img=image, **kw):
        nodes[name] = {"kind": "linux", "image": img, "network-mode": "none",
                       "labels": {"kp.role": kw.pop("role")}, **kw}

    node("internet", role="internet")
    for core in m.c["core"]["nodes"]:
        node(core, role="core")
    for sw in m.switches:
        node(sw, role="switch")
    for ep, e in m.endpoints.items():
        node(ep, wazuh_image if ep == "wazuh" else image, role=e["kind"])
    for peer in m.c["vpn"]["peers"]:
        node(peer, role="vpn-client")

    def link(a, ai, b, bi, amac=None, bmac=None):
        ea = {"node": a, "interface": ai}
        eb = {"node": b, "interface": bi}
        if amac:
            ea["mac"] = amac
        if bmac:
            eb["mac"] = bmac
        links.append({"type": "veth", "endpoints": [ea, eb]})

    cores = list(m.c["core"]["nodes"])
    link(cores[0], "peer", cores[1], "peer")
    for core in cores:
        link(core, "wan", "internet", f"to-{core}")
    for sw, s in m.switches.items():
        for up, core in s["uplinks"].items():
            link(sw, up, core, s["building"].lower())
        for p, pd in s["ports"].items():
            ep = pd["endpoint"]
            link(sw, p, ep, "eth1", None, m.endpoints[ep]["mac"])
    for i, peer in enumerate(m.c["vpn"]["peers"], start=1):
        link("internet", f"home{i}", peer, "eth1")
    return {"name": "kp", "prefix": "__lab-name", "topology": {"nodes": nodes, "links": links}}


# ---------------------------------------------------------------- Ansible inventory
def render_inventory(m: Model, sec: dict, build: Path) -> dict:
    wg = sec["wireguard"]
    groups = {"cores": {}, "switches": {}, "servers": {}, "workstations": {}, "devices": {},
              "visitors": {}, "vpn_clients": {}, "edge": {}}
    hv = {}
    for i, (core, cd) in enumerate(m.c["core"]["nodes"].items()):
        key = "core_a" if i == 0 else "core_b"
        hv[core] = {"core_key": key, "vrrp_priority": cd["priority"], "stp_priority": cd["stp_priority"],
                    "wan_ip": m.c["core"]["wan"][core]}
        groups["cores"][core] = None
    for sw, s in m.switches.items():
        hv[sw] = {"mgmt_ip": s["mgmt"], "building": s["building"],
                  "uplinks": list(s["uplinks"].keys()),
                  "ports": {p: {"mode": pd["mode"], "vlan": pd.get("vlan"), "endpoint": pd["endpoint"],
                                "isolated": pd["isolated"], "guest_vlan": m.vlan_for("GUEST", s["building"])}
                            for p, pd in s["ports"].items()}}
        groups["switches"][sw] = None
    for ep, e in m.endpoints.items():
        g = {"server": "servers", "workstation": "workstations", "device": "devices",
             "visitor": "visitors", "unknown": "visitors"}[e["kind"]]
        groups[g][ep] = None
        hv[ep] = {"mac": e["mac"], "expected_vlan": e["vlan"], "expected_ip": e["ip"],
                  "prefix": e["prefix"], "gateway": e["gw"], "static": e["static"],
                  "auth": e.get("auth"), "user": e.get("user"), "asset": e.get("asset"),
                  "building": e["building"], "zone": e["zone"]}
        if e.get("user"):
            hv[ep]["dot1x_password"] = sec["user:" + e["user"]]
        if e.get("asset"):
            a = m.assets[e["asset"]]
            hv[ep].update(asset_type=a["type"], reports=a.get("reports", []), vlan_role=a.get("vlan"))
    for peer, pd in m.c["vpn"]["peers"].items():
        groups["vpn_clients"][peer] = None
        i = list(m.c["vpn"]["peers"]).index(peer) + 1
        hv[peer] = {"vpn_group": pd["group"], "vpn_address": pd["address"],
                    "home_ip": f"192.0.2.{10 + i}", "home_gw": "192.0.2.1", "home_if": f"home{i}",
                    "wg_private": wg[peer]["private"], "wg_public": wg[peer]["public"]}
    groups["edge"]["internet"] = None
    hv["internet"] = {"homes": [hv[p]["home_if"] for p in m.c["vpn"]["peers"]]}

    allv = {
        "ansible_connection": "community.docker.docker",
        "ansible_python_interpreter": "/usr/bin/python3",
        "service_manager": "supervisor",
        "build_dir": str(build),
        "repo_dir": str(ROOT),
        "campus_vlans": [v for v in m.vlans.values()],
        "lan_vlans": [v for v in m.vlans.values() if v.get("subnet")],
        "core_wan": m.c["core"]["wan"],
        "vpn": m.c["vpn"],
        "vpn_peers": [{"name": p, "address": d["address"], "public": wg[p]["public"]}
                      for p, d in m.c["vpn"]["peers"].items()],
        "wg_core_private": wg["core"]["private"], "wg_core_public": wg["core"]["public"],
        "radius_secret": sec["radius"], "wazuh_password": sec["wazuh-registration"],
        "vrrp_password": sec["vrrp"][:8],
        "campus_ops_url": "https://" + m.c["services"]["campus-ops"]["address"],
        "services": m.c["services"],
        "dhcp_reservations": [{"mac": e["mac"], "ip": e["ip"], "name": n}
                              for n, e in m.endpoints.items() if e["reserved"] and e["ip"]],
        "switch_mgmt": {sw: s["mgmt"] for sw, s in m.switches.items()},
        "token_seed": sec["token-seed"],
        "db_password": sec["db"],
    }
    inv = {"all": {"vars": allv, "children": {}}}
    for g, hosts in groups.items():
        inv["all"]["children"][g] = {"hosts": {h: hv[h] for h in hosts}}
    target = os.environ.get("KP_TARGET", "rehearsal")
    if target == "proxmox":
        # pct exec over SSH to the Proxmox host (community.general.proxmox_pct_remote);
        # VMIDs follow the node order of the topology, as proxmox/create-lab.sh assigns them
        order = list(render_clab(m, "x", "x")["topology"]["nodes"])
        base = int(os.environ.get("KP_VMID_BASE", "6000"))
        allv.update(ansible_connection="community.general.proxmox_pct_remote",
                    ansible_user="root", ansible_host=os.environ.get("KP_PVE_HOST", "pve.lan"))
        for g in inv["all"]["children"].values():
            for h, v in g["hosts"].items():
                v.pop("ansible_host", None)
                v["proxmox_vmid"] = base + order.index(h)
    else:
        # docker connection: the container name is kp-<node>
        for g in inv["all"]["children"].values():
            for h, v in g["hosts"].items():
                v["ansible_host"] = f"kp-{h}"
    return inv


# ---------------------------------------------------------------- Wazuh
WAZUH_DECODERS = """<!-- Kestrel Point decoders. Switches and doors send syslog whose message is JSON;
     Wazuh's pre-decoder takes the program name (kp-nac, kp-door) off the header. -->
<decoder name="kp-nac">
  <program_name>^kp-nac$</program_name>
  <plugin_decoder>JSON_Decoder</plugin_decoder>
</decoder>
<decoder name="kp-door">
  <program_name>^kp-door$</program_name>
  <plugin_decoder>JSON_Decoder</plugin_decoder>
</decoder>
"""

WAZUH_RULES = """<!-- Kestrel Point rules: 100100-100199. Levels: 3 info, 8 notable, 10+ incident. -->
<group name="kestrel,nac,">
  <rule id="100100" level="3">
    <decoded_as>kp-nac</decoded_as>
    <description>KP NAC: $(event) on $(switch) $(port)</description>
  </rule>
  <rule id="100101" level="5">
    <if_sid>100100</if_sid>
    <field name="event">^authorized$</field>
    <description>KP NAC: $(method) authorized $(mac) on $(switch) $(port) into VLAN $(vlan)</description>
  </rule>
  <rule id="100102" level="7">
    <if_sid>100100</if_sid>
    <field name="event">^rejected$|^quarantined$</field>
    <description>KP NAC: $(mac) $(event) on $(switch) $(port): $(reason)</description>
  </rule>
  <rule id="100103" level="10" frequency="5" timeframe="60">
    <if_matched_sid>100102</if_matched_sid>
    <same_field>port</same_field>
    <description>KP NAC: repeated authentication failures on one port (possible password guessing)</description>
    <mitre><id>T1110</id></mitre>
  </rule>
  <rule id="100104" level="12">
    <if_sid>100100</if_sid>
    <field name="event">^duplicate_mac$</field>
    <description>KP NAC: MAC $(mac) seen on two ports at once ($(switch) $(port) and $(other_port)): possible MAC spoofing</description>
    <mitre><id>T1557</id></mitre>
  </rule>
  <rule id="100105" level="8">
    <if_sid>100100</if_sid>
    <field name="event">^radius_unreachable$</field>
    <description>KP NAC: $(switch) cannot reach RADIUS server $(server)</description>
  </rule>
</group>

<group name="kestrel,physical,">
  <rule id="100120" level="3">
    <decoded_as>kp-door</decoded_as>
    <description>KP door: $(result) $(badge) at $(door)</description>
  </rule>
  <rule id="100121" level="10">
    <if_sid>100120</if_sid>
    <field name="result">^forced$</field>
    <description>KP door: door forced open at $(door)</description>
  </rule>
  <rule id="100122" level="10">
    <if_sid>100120</if_sid>
    <field name="reason">^badge_disabled$</field>
    <description>KP door: disabled badge $(badge) presented at $(door)</description>
  </rule>
  <rule id="100123" level="8">
    <if_sid>100120</if_sid>
    <field name="result">^held$</field>
    <description>KP door: door held open at $(door)</description>
  </rule>
  <rule id="100124" level="10" frequency="3" timeframe="120">
    <if_matched_sid>100120</if_matched_sid>
    <same_field>badge</same_field>
    <field name="result">^denied$</field>
    <description>KP door: badge $(badge) denied repeatedly</description>
  </rule>
</group>

<group name="kestrel,ids,">
  <!-- Suricata alerts from the cores (eve.json). 86601 is Wazuh's own Suricata alert rule. -->
  <rule id="100140" level="10">
    <if_sid>86601</if_sid>
    <field name="alert.signature">^KP </field>
    <field name="alert.severity">^1$</field>
    <description>KP IDS: $(alert.signature) from $(src_ip)</description>
    <group>kp_block,</group>
  </rule>
  <rule id="100141" level="8">
    <if_sid>86601</if_sid>
    <field name="alert.signature">^KP </field>
    <field name="alert.severity">^2$|^3$</field>
    <description>KP IDS: $(alert.signature) from $(src_ip)</description>
  </rule>
</group>

<group name="kestrel,radius,">
  <rule id="100160" level="0">
    <decoded_as>json</decoded_as>
    <field name="kp_source">^radius$</field>
    <description>KP RADIUS event</description>
  </rule>
  <rule id="100161" level="5">
    <if_sid>100160</if_sid>
    <field name="result">^reject$</field>
    <description>KP RADIUS: $(user) rejected via $(nas)</description>
  </rule>
  <rule id="100162" level="10" frequency="5" timeframe="60">
    <if_matched_sid>100161</if_matched_sid>
    <same_field>user</same_field>
    <description>KP RADIUS: 5 rejects for $(user) in 60 s (password guessing)</description>
    <mitre><id>T1110</id></mitre>
  </rule>
</group>

<group name="kestrel,firewall,">
  <rule id="100180" level="0">
    <decoded_as>json</decoded_as>
    <field name="oob.prefix">kp-</field>
    <description>KP firewall drop</description>
  </rule>
  <rule id="100181" level="8" frequency="40" timeframe="20">
    <if_matched_sid>100180</if_matched_sid>
    <same_field>src_ip</same_field>
    <description>KP firewall: many dropped connections from $(src_ip) (scan or misconfiguration)</description>
    <group>kp_block,</group>
  </rule>
</group>
"""


# ---------------------------------------------------------------- Suricata
def render_suricata(m: Model) -> str:
    dev = ", ".join(m.vlans[v]["subnet"] for v in m.vlan_ids["BMS"] + m.vlan_ids["PHYSEC"])
    guest = ", ".join(m.vlans[v]["subnet"] for v in m.vlan_ids["GUEST"])
    bms = ", ".join(m.vlans[v]["subnet"] for v in m.vlan_ids["BMS"])
    return f"""# Kestrel Point IDS rules (sid 9100001-9100099). Rendered by tools/render.py.
# Severity 1 (priority:1) alerts trigger the Wazuh active response that quarantines the source.
# The sweep rule leaves out 443: devices talk to campus-ops over HTTPS all day, and a device
# retrying its own allowed service is not a scan (the first recovery run quarantined door-b3
# for exactly that).
alert tcp [{dev}] any -> $HOME_NET !443 (msg:"KP device VLAN host scanning (SYN sweep)"; flags:S,12; detection_filter:track by_src, count 25, seconds 10; priority:1; classtype:attempted-recon; sid:9100001; rev:1;)
alert tcp [{dev}] any -> $HOME_NET [22,23,445,3389,5432] (msg:"KP device VLAN host opened an admin or database port"; flags:S,12; priority:1; classtype:policy-violation; sid:9100002; rev:1;)
alert tcp [{guest}] any -> [10.60.0.0/16] any (msg:"KP guest tried to reach the campus"; flags:S,12; detection_filter:track by_src, count 5, seconds 30; priority:2; classtype:policy-violation; sid:9100003; rev:1;)
alert dns any any -> any any (msg:"KP DNS lookup of a lab-blocked domain"; dns.query; content:"badactor.test"; nocase; endswith; priority:1; classtype:trojan-activity; sid:9100004; rev:1;)
alert http any any -> any any (msg:"KP scanner user-agent against a campus web service"; http.user_agent; pcre:"/(nmap|sqlmap|nikto)/i"; priority:2; classtype:web-application-attack; sid:9100005; rev:1;)
alert tcp any any -> [{bms}] 502 (msg:"KP Modbus write to a building controller"; flow:to_server,established; content:"|00 00|"; offset:2; depth:2; byte_test:1,=,6,7; priority:2; classtype:policy-violation; sid:9100006; rev:1;)
alert tcp any any -> [{bms}] 502 (msg:"KP Modbus write to a building controller (multiple registers)"; flow:to_server,established; content:"|00 00|"; offset:2; depth:2; byte_test:1,=,16,7; priority:2; classtype:policy-violation; sid:9100007; rev:1;)
alert tcp [$HOME_NET,!{m.vlans[100]["subnet"]}] any -> $HOME_NET 5432 (msg:"KP database connection from outside the server VLAN"; flags:S,12; priority:1; classtype:policy-violation; sid:9100008; rev:1;)
"""


# ---------------------------------------------------------------- policy matrix doc
def render_policy_doc(m: Model, probes: list[dict]) -> str:
    out = ["# Policy matrix", "",
           "Rendered by `tools/render.py` from `campus/campus.yaml`. Default deny: a flow that is not",
           "listed here is dropped and logged at the core.", "",
           "## VLANs", "", "| VLAN | Name | Subnet | Gateway (VIP) | Purpose |", "| --- | --- | --- | --- | --- |"]
    for v in m.vlans.values():
        out.append(f"| {v['id']} | {v['name']} | {v.get('subnet') or '-'} | {v.get('gw') or 'none'} | {v['purpose']} |")
    out += ["", "## Allowed flows", "", "| From | To | Ports | Note |", "| --- | --- | --- | --- |"]
    for r in m.c["policy"]:
        to = ", ".join(r["services"]) if r["to"] == "services" else r["to"]
        ports = ", ".join(r.get("ports") or ["service ports"])
        out.append(f"| {r['from']} | {to} | {ports} | {r.get('note', '')} |")
    out += ["", f"## Segmentation probes ({len(probes)})", "",
            "The rehearsal runs each probe from a real endpoint and compares the result.", "",
            "| From class | Endpoint | Target | Port | Expected |", "| --- | --- | --- | --- | --- |"]
    for p in probes:
        out.append(f"| {p['class']} | {p['from']} | {p['target']} | {p['proto']}/{p['port']} | {p['expect']} |")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- register coverage doc
def render_coverage_doc(m: Model) -> str:
    reg, prof = m.r, m.p["profiles"]
    zones_by_profile = {}
    for z, zd in m.zones.items():
        zones_by_profile.setdefault(zd["profile"], []).append(z)
    out = ["# DCB register coverage", "",
           "Rendered by `tools/render.py` from `campus/register-coverage.yaml`. The project names and",
           "investment-area tags come from the public Defence Capabilities Blueprint catalogue; the",
           "register's proposed requirements for every Real Property campus project are the same five,",
           "and this one system meets them once, with a facility profile per kind of building.",
           "Nothing here is a DND design, site or system.", "",
           "## Demonstrated directly", "", "| DCB # | Project | What here |", "| --- | --- | --- |"]
    for x in reg["primary"] + reg["network_and_access"]:
        out.append(f"| {x['dcb']} | {x['name']} | {x.get('covers') or 'the whole campus: network, security and facilities'} |")
    n = len(reg["primary"]) + len(reg["network_and_access"])
    out += ["", "## Demonstrated through a facility profile", "",
            "| Profile | Zone in the lab | Inspections and limits | DCB projects |", "| --- | --- | --- | --- |"]
    for pname, items in reg["by_profile"].items():
        p = prof[pname]
        ins = ", ".join(i["name"] for i in p.get("inspections", []))
        env = ", ".join(f"{k} {'-'.join(str(v[x]) for x in ('min', 'max') if x in v)}" for k, v in (p.get("environment") or {}).items())
        projects = "<br>".join(f"#{x['dcb']} {x['name']}" for x in items)
        out.append(f"| {pname} | {', '.join(zones_by_profile.get(pname, []))} | {ins}; {env} | {projects} |")
        n += len(items)
    out += ["", f"**{n} register entries** are covered.", "", "## Not covered", "",
            "Real Property entries whose work is civil engineering rather than a campus building:", ""]
    for x in reg["not_covered"]:
        out.append(f"- #{x['dcb']} {x['name']}" + (f" ({x['reason']})" if x.get("reason") else ""))
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- OPNsense
def render_opnsense(m: Model, sec: dict) -> str:
    """config.xml fragment set for an OPNsense CARP pair. Imported on the primary,
    then synchronised to the secondary with XMLRPC sync. Not yet booted (see docs)."""
    from xml.sax.saxutils import escape as x
    ifs, vlans, vips, rules, dhcp = [], [], [], [], []
    ifs.append("    <wan><enable>1</enable><if>vtnet0</if><ipaddr>%s</ipaddr><subnet>29</subnet>"
               "<gateway>WAN_GW</gateway><descr>WAN</descr></wan>" % m.c["core"]["wan"]["core-a"])
    ifs.append("    <opt99><enable>1</enable><if>vtnet2</if><ipaddr>172.31.255.1</ipaddr><subnet>30</subnet>"
               "<descr>PFSYNC</descr></opt99>")
    n = 1
    tag = {}
    for v in m.vlans.values():
        if not v.get("subnet"):
            continue
        name = f"opt{n}"
        tag[v["id"]] = name
        vlans.append(f"    <vlan><if>vtnet1</if><tag>{v['id']}</tag><descr>{x(v['name'])}</descr>"
                     f"<vlanif>vlan0.{v['id']}</vlanif></vlan>")
        ifs.append(f"    <{name}><enable>1</enable><if>vlan0.{v['id']}</if><ipaddr>{v['core_a']}</ipaddr>"
                   f"<subnet>{v['prefix']}</subnet><descr>{x(v['name'])}</descr></{name}>")
        vips.append(f"    <vip><mode>carp</mode><interface>{name}</interface><vhid>{v['id'] % 255}</vhid>"
                    f"<advskew>0</advskew><advbase>1</advbase><password>{x(sec['vrrp'])}</password>"
                    f"<subnet>{v['gw']}</subnet><subnet_bits>{v['prefix']}</subnet_bits>"
                    f"<descr>{x(v['name'])} gateway</descr></vip>")
        dhcp.append(f"    <{name}><enable>1</enable><range><from>{v['dhcp_a'][0]}</from><to>{v['dhcp_b'][1]}</to></range>"
                    f"<gateway>{v['gw']}</gateway><dnsserver>{m.c['core']['dns']}</dnsserver>"
                    f"<failover_peerip>{v['core_b']}</failover_peerip></{name}>")
        n += 1
    for r in m.rules:
        iface = "wireguard" if r["iif"] == "wg0" else tag[int(r["iif"].split(".")[1])]
        for p in (r["ports"] or ["any"]):
            proto, port = ("any", None) if p == "any" else p.split("/")
            dst = "<any/>" if r["kind"] == "internet" else f"<network>{r['cidr']}</network>"
            if r["kind"] == "internet":
                dst = "<address>!RFC1918</address>" if False else "<network>!lan_supernet</network>"
            rules.append(
                "    <rule><type>pass</type><interface>%s</interface><ipprotocol>inet</ipprotocol>"
                "<protocol>%s</protocol><source><network>%s</network></source>"
                "<destination>%s%s</destination><descr>%s</descr></rule>" % (
                    iface, proto, r["saddr"], dst, f"<port>{port}</port>" if port else "",
                    x(f"{r['src']} -> {r['name']}")))
    return "\n".join([
        '<?xml version="1.0"?>',
        "<!-- Kestrel Point core for OPNsense 25.x, rendered by tools/render.py.",
        "     Import with System > Configuration > Backups (partial restore of the listed sections).",
        "     Interfaces vtnet0 = WAN, vtnet1 = campus trunk, vtnet2 = CARP/pfsync link. -->",
        "<opnsense>",
        "  <interfaces>", *ifs, "  </interfaces>",
        "  <vlans>", *vlans, "  </vlans>",
        "  <virtualip>", *vips, "  </virtualip>",
        "  <dhcpd>", *dhcp, "  </dhcpd>",
        "  <filter>", *rules, "  </filter>",
        "  <aliases><alias><name>lan_supernet</name><type>network</type>"
        f"<content>{m.c['campus']['supernet']}</content></alias></aliases>",
        "  <hasync><pfsyncenabled>on</pfsyncenabled><pfsyncinterface>opt99</pfsyncinterface>"
        "<synchronizetoip>172.31.255.2</synchronizetoip></hasync>",
        "</opnsense>", ""])


# ---------------------------------------------------------------- main
def render(build: Path) -> Model:
    c, p, r = load()
    m = Model(c, p, r)
    if m.errors:
        for e in m.errors:
            print("error:", e, file=sys.stderr)
        raise SystemExit(1)
    users = [f"user:{u}" for u in c["people"]]
    sec = load_secrets(ROOT / ".secrets" / "secrets.json",
                       users + ["radius", "vrrp", "wazuh-registration", "token-seed", "db"],
                       ["core", *c["vpn"]["peers"]])
    if build.exists():
        shutil.rmtree(build)
    for d in ("core", "radius", "wazuh", "suricata", "clab", "ansible", "docs", "opnsense"):
        (build / d).mkdir(parents=True)
    probes = expected_matrix(m)
    (build / "model.json").write_text(json.dumps(m.to_json(), indent=1))
    (build / "expected-matrix.json").write_text(json.dumps(probes, indent=1))
    (build / "core" / "nftables.nft").write_text(render_nft(m))
    auth, clients = render_radius(m, sec)
    (build / "radius" / "authorize").write_text(auth)
    (build / "radius" / "clients.conf").write_text(clients)
    (build / "wazuh" / "kp_decoders.xml").write_text(WAZUH_DECODERS)
    (build / "wazuh" / "kp_rules.xml").write_text(WAZUH_RULES)
    (build / "suricata" / "campus.rules").write_text(render_suricata(m))
    (build / "docs" / "policy-matrix.md").write_text(render_policy_doc(m, probes))
    (build / "docs" / "register-coverage.md").write_text(render_coverage_doc(m))
    for doc in ("policy-matrix.md", "register-coverage.md"):
        shutil.copy(build / "docs" / doc, ROOT / "docs" / doc)
    (build / "opnsense" / "config.xml").write_text(render_opnsense(m, sec))
    image = os.environ.get("KP_IMAGE", "campus-node:dev")
    wimage = os.environ.get("KP_WAZUH_IMAGE", "campus-wazuh:dev")
    (build / "clab" / "campus.clab.yml").write_text(
        yaml.safe_dump(render_clab(m, image, wimage), sort_keys=False))
    (build / "ansible" / "inventory.yml").write_text(
        yaml.safe_dump(render_inventory(m, sec, build), sort_keys=False))
    os.chmod(build / "ansible" / "inventory.yml", 0o600)
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--out", default=str(ROOT / "build"))
    a = ap.parse_args()
    if a.check:
        with tempfile.TemporaryDirectory() as t:
            m = render(Path(t) / "build")
    else:
        m = render(Path(a.out))
    print(f"rendered: {len(m.vlans)} VLANs, {len(m.switches)} switches, {len(m.endpoints)} endpoints, "
          f"{len(m.rules)} firewall rules, {len(m.assets)} assets")


if __name__ == "__main__":
    main()
