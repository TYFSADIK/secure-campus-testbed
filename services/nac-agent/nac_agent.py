#!/usr/bin/env python3
"""Kestrel Point switch NAC agent.

Runs on every access switch next to hostapd. It does four jobs:

1. RADIUS relay with failover. hostapd sends its 802.1X RADIUS traffic to
   127.0.0.1; the agent forwards each packet unchanged to the first RADIUS server
   that answers (radius-1, then radius-2) from the switch's management address.
   Both legs use the same shared secret, so the authenticators stay valid.
2. Dynamic VLAN. When an Access-Accept passes through, the agent reads
   Tunnel-Private-Group-Id and moves the port into that VLAN before hostapd sees
   the reply (hostapd's own dynamic VLAN cannot drive a VLAN-aware bridge port).
3. MAC Authentication Bypass. A device that never speaks EAPOL is checked by MAC
   address against RADIUS (the MAB list comes from the asset register). If RADIUS
   rejects it, the port stays in quarantine, or joins GUEST on a lobby port.
4. Port watch. Link down or EAPOL logoff returns the port to quarantine; the same
   MAC on two ports at once is reported and the newer port is quarantined.

Events go to /var/log/campus/nac.jsonl and, as syslog, to Wazuh. The current port
table is written to /run/nac/state.json for the tests.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import yaml

QUARANTINE = 999
STATE = Path("/run/nac/state.json")
EVENTS = Path("/var/log/campus/nac.jsonl")

# RADIUS codes and attributes
ACCESS_REQUEST, ACCESS_ACCEPT, ACCESS_REJECT, ACCESS_CHALLENGE = 1, 2, 3, 11
A_USER_NAME, A_USER_PASSWORD, A_NAS_IP, A_SERVICE_TYPE = 1, 2, 4, 6
A_REPLY_MESSAGE, A_CALLING_STATION, A_NAS_IDENTIFIER = 18, 31, 32
A_NAS_PORT_TYPE, A_TUNNEL_PGID, A_MSG_AUTH = 61, 81, 80


def attrs(packet: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 20
    while i + 2 <= len(packet):
        t, ln = packet[i], packet[i + 1]
        if ln < 2:
            break
        out.append((t, packet[i + 2:i + ln]))
        i += ln
    return out


def attr(packet: bytes, t: int) -> bytes | None:
    for k, v in attrs(packet):
        if k == t:
            return v
    return None


def tunnel_vlan(packet: bytes) -> int | None:
    v = attr(packet, A_TUNNEL_PGID)
    if v is None:
        return None
    if v and v[0] < 0x20:          # optional tag byte (RFC 2868)
        v = v[1:]
    try:
        return int(v.decode())
    except ValueError:
        return None


def mac_plain(mac: str) -> str:
    return mac.replace(":", "").replace("-", "").lower()


class Agent:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.name = cfg["switch"]
        self.secret = cfg["radius_secret"].encode()
        self.servers = list(cfg["radius_servers"])
        self.dead_until: dict[str, float] = {}
        self.mgmt_ip = cfg["mgmt_ip"]
        self.ports: dict[str, dict] = {}
        for p, pd in cfg["ports"].items():
            self.ports[p] = {"mode": pd["mode"], "vlan": pd.get("vlan") if pd["mode"] == "static" else QUARANTINE,
                             "method": "static" if pd["mode"] == "static" else None, "mac": None,
                             "user": None, "since": time.time(), "first_seen": None, "mab_tried": None,
                             "guest_vlan": pd.get("guest_vlan"), "blocked_macs": {}}
        self.lock = threading.RLock()
        self.syslog = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.mab_delay = float(cfg.get("mab_delay_s", 6))
        self.restore()

    # ---------------------------------------------------------- events/state
    def event(self, ev: str, **kw):
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + f".{int(time.time()*1000)%1000:03d}Z",
               "kp_source": "nac", "event": ev, "switch": self.name, **kw}
        line = json.dumps(rec, separators=(",", ":"))
        EVENTS.parent.mkdir(parents=True, exist_ok=True)
        with EVENTS.open("a") as f:
            f.write(line + "\n")
        try:
            msg = f"<134>{time.strftime('%b %d %H:%M:%S')} {self.name} kp-nac: {line}"
            self.syslog.sendto(msg.encode(), (self.cfg["syslog_server"], 514))
        except OSError:
            pass
        print(line, flush=True)

    def save(self):
        STATE.parent.mkdir(parents=True, exist_ok=True)
        with self.lock:
            data = {p: {k: v for k, v in d.items() if k != "blocked_macs"} for p, d in self.ports.items()}
        tmp = STATE.with_suffix(".tmp")
        tmp.write_text(json.dumps({"switch": self.name, "updated": time.time(), "ports": data}, indent=1))
        tmp.replace(STATE)

    def restore(self):
        """After an agent restart keep authorized ports as the bridge has them."""
        if not STATE.exists():
            return
        try:
            old = json.loads(STATE.read_text())["ports"]
        except (ValueError, KeyError):
            return
        for p, d in old.items():
            if p in self.ports and self.ports[p]["mode"] != "static" and d.get("method"):
                if self.bridge_pvid(p) == d.get("vlan"):
                    self.ports[p].update({k: d[k] for k in ("vlan", "method", "mac", "user", "since")})

    # ---------------------------------------------------------- bridge control
    def sh(self, *cmd: str) -> str:
        return subprocess.run(cmd, check=False, capture_output=True, text=True).stdout

    def bridge_pvid(self, port: str) -> int | None:
        try:
            data = json.loads(self.sh("bridge", "-j", "vlan", "show", "dev", port) or "[]")
        except ValueError:
            return None
        for entry in data:
            for v in entry.get("vlans", []):
                if "PVID" in v.get("flags", []):
                    return v["vlan"]
        return None

    def set_vlan(self, port: str, vlan: int, method: str | None, mac: str | None, user: str | None,
                 reason: str = ""):
        with self.lock:
            cur = self.bridge_pvid(port)
            if cur != vlan:
                if cur is not None:
                    self.sh("bridge", "vlan", "del", "dev", port, "vid", str(cur))
                self.sh("bridge", "vlan", "add", "dev", port, "vid", str(vlan), "pvid", "untagged")
                self.sh("bridge", "fdb", "flush", "dev", port, "dynamic")
            d = self.ports[port]
            d.update(vlan=vlan, method=method, mac=mac, user=user, since=time.time())
            if vlan == QUARANTINE:
                d.update(first_seen=None)
        self.save()
        if vlan == QUARANTINE:
            self.event("quarantined", port=port, mac=mac, reason=reason or "not authorized", vlan=vlan)
        else:
            self.event("authorized", port=port, mac=mac, user=user, method=method, vlan=vlan)

    # ---------------------------------------------------------- RADIUS
    def server_order(self):
        now = time.time()
        live = [s for s in self.servers if self.dead_until.get(s, 0) <= now]
        dead = [s for s in self.servers if s not in live]
        return live + dead

    def ask(self, packet: bytes, udp_port: int = 1812, timeout: float = 1.5) -> tuple[bytes | None, str | None]:
        for host in self.server_order():
            server = (host, udp_port)
            for attempt in range(2):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    s.bind((self.mgmt_ip, 0))
                    s.settimeout(timeout)
                    s.sendto(packet, server)
                    reply, _ = s.recvfrom(4096)
                    if reply[1] == packet[1]:
                        if self.dead_until.pop(server[0], None):
                            self.event("radius_recovered", server=server[0])
                        return reply, server[0]
                except OSError:
                    continue
                finally:
                    s.close()
            if self.dead_until.get(server[0], 0) <= time.time():
                self.event("radius_unreachable", server=server[0])
            self.dead_until[server[0]] = time.time() + 30
        return None, None

    def handle_hostapd(self, sock: socket.socket, packet: bytes, src, udp_port: int):
        nas = (attr(packet, A_NAS_IDENTIFIER) or b"").decode(errors="replace")
        port = nas.split(":", 1)[1] if ":" in nas else None
        mac = (attr(packet, A_CALLING_STATION) or b"").decode(errors="replace").replace("-", ":").lower()
        user = (attr(packet, A_USER_NAME) or b"").decode(errors="replace")
        reply, server = self.ask(packet, udp_port)
        if reply is None:
            return  # hostapd retries; the port stays where it is
        code = reply[0]
        if packet[0] == ACCESS_REQUEST and port in self.ports:
            if code == ACCESS_ACCEPT:
                vlan = tunnel_vlan(reply)
                if vlan is None:
                    self.event("rejected", port=port, mac=mac, user=user, reason="accept without VLAN",
                               method="dot1x")
                else:
                    self.set_vlan(port, vlan, "dot1x", mac, user)
            elif code == ACCESS_REJECT:
                msg = (attr(reply, A_REPLY_MESSAGE) or b"").decode(errors="replace")
                self.event("rejected", port=port, mac=mac, user=user, method="dot1x",
                           reason=msg or "rejected", server=server)
        sock.sendto(reply, src)

    def relay(self, listen_port: int):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", listen_port))
        while True:
            packet, src = sock.recvfrom(4096)
            threading.Thread(target=self.handle_hostapd, args=(sock, packet, src, listen_port), daemon=True).start()

    def mab_request(self, port: str, mac: str) -> bytes:
        ident = os.urandom(1)[0]
        auth = os.urandom(16)
        user = mac_plain(mac).encode()
        # User-Password (RFC 2865 5.2): password padded to 16, XOR MD5(secret + authenticator)
        pw = user + b"\0" * (-len(user) % 16)
        enc, last = b"", auth
        for i in range(0, len(pw), 16):
            b = hashlib.md5(self.secret + last).digest()
            last = bytes(x ^ y for x, y in zip(pw[i:i + 16], b))
            enc += last
        a = [(A_USER_NAME, user), (A_USER_PASSWORD, enc),
             (A_NAS_IP, socket.inet_aton(self.mgmt_ip)), (A_SERVICE_TYPE, struct.pack("!I", 10)),
             (A_CALLING_STATION, mac.replace(":", "-").upper().encode()),
             (A_NAS_IDENTIFIER, f"{self.name}:{port}".encode()), (A_NAS_PORT_TYPE, struct.pack("!I", 15)),
             (A_MSG_AUTH, b"\0" * 16)]
        body = b"".join(struct.pack("!BB", t, len(v) + 2) + v for t, v in a)
        pkt = struct.pack("!BBH", ACCESS_REQUEST, ident, 20 + len(body)) + auth + body
        ma = hmac.new(self.secret, pkt, hashlib.md5).digest()
        return pkt[:-16] + ma

    def try_mab(self, port: str, mac: str):
        d = self.ports[port]
        d["mab_tried"] = time.time()
        reply, server = self.ask(self.mab_request(port, mac))
        if reply is None:
            self.event("quarantined", port=port, mac=mac, reason="no RADIUS server reachable", vlan=QUARANTINE)
            d["mab_tried"] = time.time() - 50  # retry soon
            return
        if reply[0] == ACCESS_ACCEPT and tunnel_vlan(reply):
            self.set_vlan(port, tunnel_vlan(reply), "mab", mac, None)
        elif d["mode"] == "dot1x-guest" and d.get("guest_vlan"):
            self.event("rejected", port=port, mac=mac, method="mab", reason="unknown MAC, guest port")
            self.set_vlan(port, d["guest_vlan"], "guest", mac, None)
        else:
            self.event("rejected", port=port, mac=mac, method="mab", reason="unknown MAC")
            self.event("quarantined", port=port, mac=mac, reason="unknown MAC", vlan=QUARANTINE)

    # ---------------------------------------------------------- port watch
    def fdb(self) -> dict[str, list[tuple[str, int]]]:
        """port -> [(mac, vlan)] learned on access ports."""
        out: dict[str, list] = {}
        try:
            data = json.loads(self.sh("bridge", "-j", "fdb", "show", "br", "br0") or "[]")
        except ValueError:
            return out
        for e in data:
            port = e.get("ifname")
            if port not in self.ports or e.get("state") == "permanent" or "self" in e.get("flags", []):
                continue
            out.setdefault(port, []).append((e["mac"].lower(), e.get("vlan")))
        return out

    def link_up(self, port: str) -> bool:
        try:
            return Path(f"/sys/class/net/{port}/operstate").read_text().strip() == "up"
        except OSError:
            return False

    def eapol_station(self, port: str) -> tuple[bool, bool]:
        """-> (station present, authorized)"""
        out = self.sh("hostapd_cli", "-p", "/run/hostapd", "-i", port, "all_sta")
        present = any(len(l) == 17 and l.count(":") == 5 for l in out.splitlines())
        return present, "[AUTHORIZED]" in out

    def watch(self):
        while True:
            time.sleep(1)
            try:
                self.tick()
            except Exception as e:  # keep the switch running whatever happens
                self.event("agent_error", error=repr(e))

    def tick(self):
        fdb = self.fdb()
        now = time.time()
        # duplicate MAC across ports
        owners: dict[str, list[str]] = {}
        for port, entries in fdb.items():
            for mac, _ in entries:
                owners.setdefault(mac, []).append(port)
        for mac, ports in owners.items():
            if len(ports) < 2:
                continue
            # the legitimate port is the one this MAC is already authorised on
            legit = [p for p in ports if self.ports[p]["mac"] == mac and self.ports[p]["vlan"] != QUARANTINE]
            keep = legit[0] if legit else min(ports, key=lambda p: self.ports[p]["since"])
            for other in ports:
                if other == keep:
                    continue
                d = self.ports[other]
                if d["blocked_macs"].get(mac, 0) > now:
                    continue
                d["blocked_macs"][mac] = now + 300
                self.event("duplicate_mac", port=other, other_port=keep, mac=mac)
                if d["mode"] != "static" and d["vlan"] != QUARANTINE:
                    self.set_vlan(other, QUARANTINE, None, mac, None, reason="duplicate MAC")
        for port, d in self.ports.items():
            if d["mode"] == "static":
                continue
            up = self.link_up(port)
            if not up:
                if d["vlan"] != QUARANTINE:
                    self.set_vlan(port, QUARANTINE, None, d["mac"], None, reason="link down")
                d["first_seen"] = None
                continue
            present, authorized = self.eapol_station(port)
            if d["method"] == "dot1x" and not authorized:
                self.set_vlan(port, QUARANTINE, None, d["mac"], None, reason="802.1X session ended")
                continue
            if d["vlan"] != QUARANTINE or present:
                continue
            macs = [m for m, v in fdb.get(port, []) if d["blocked_macs"].get(m, 0) <= now]
            if not macs:
                d["first_seen"] = None
                continue
            if d["first_seen"] is None:
                d["first_seen"] = now
                continue
            if now - d["first_seen"] < self.mab_delay:
                continue
            if d["mab_tried"] and now - d["mab_tried"] < 60:
                continue
            self.try_mab(port, macs[0])

    def run(self):
        self.save()
        self.event("agent_started", ports=len(self.ports), servers=self.servers)
        for lp in (1812, 1813):
            threading.Thread(target=self.relay, args=(lp,), daemon=True).start()
        self.watch()


def main():
    cfg = yaml.safe_load(Path(sys.argv[1] if len(sys.argv) > 1 else "/etc/campus/nac.yaml").read_text())
    Agent(cfg).run()


if __name__ == "__main__":
    main()
