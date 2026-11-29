"""Security scenarios: IDS -> SIEM -> response -> incident, password guessing, physical access."""
from __future__ import annotations

import json
import time
from datetime import datetime

from lab import MODEL, Report, api, nac_state, port_of, put, sh, wait, wazuh_alerts

MANAGER, SECURITY, TECH, VIEWER, CONTRACTOR = "a.moreau", "j.tremblay", "m.lavoie", "s.nguyen", "t.contract"


def incidents_since(inc_id: int) -> list[dict]:
    code, rows = api("GET", f"/api/incidents?since_id={inc_id}", SECURITY)
    return rows if code == 200 else []


def incidents_touched(t0: float) -> list[dict]:
    """Incidents opened or updated (a repeat of the same alert) since t0."""
    return [i for i in incidents_since(0) if datetime.fromisoformat(i["last_seen"]).timestamp() >= t0 - 1]


def last_incident_id() -> int:
    rows = incidents_since(0)
    return max((i["id"] for i in rows), default=0)


def quarantined(core: str, ip: str) -> bool:
    _, out = sh(core, "nft list set inet campus quarantine")
    return ip in out


def q_time(core: str, ip: str) -> float | None:
    _, out = sh(core, f"grep 'quarantined {ip} ' /var/log/campus/quarantine.log | tail -1 | cut -d' ' -f1")
    out = out if "+" in out else ""
    return datetime.fromisoformat(out).timestamp() if out else None


def release(ip: str):
    for c in ("core-a", "core-b"):
        sh(c, f"kp-release {ip}")


def reset(ip: str):
    """Test setup: no block and no operator-release marker for this address."""
    for c in ("core-a", "core-b"):
        sh(c, f"rm -f /var/lib/campus/released/{ip}; nft delete element inet campus quarantine '{{ {ip} }}' 2>/dev/null; true")


def swipe(door: str, zone: str, badge: str) -> dict:
    _, out = sh(door, f"curl -s -XPOST localhost:8080/swipe -d '{json.dumps({'zone': zone, 'badge': badge})}'")
    return json.loads(out)


def door_state(door: str) -> dict:
    return json.loads(sh(door, "curl -s localhost:8080/state")[1])


# --------------------------------------------------------------------------- IDS
def ids(r: Report):
    # 1) a compromised door controller scans the server VLAN
    door = "door-b1"
    ip = MODEL["endpoints"][door]["ip"]
    reset(ip)
    inc0 = last_incident_id()
    t0 = time.time()
    sh(door, "nmap -Pn -n -T4 --max-retries 0 -p 1-300 10.60.100.10 >/dev/null 2>&1 &")
    al, _ = wait(lambda: [a for a in wazuh_alerts(t0, {"100140"}) if a.get("data", {}).get("src_ip") == ip], 60)
    r.check("door controller scanning 10.60.100.10: Suricata alert reaches Wazuh as rule 100140 (level 10)", al)
    if al:
        eve_ts = datetime.strptime(al[0]["data"]["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z").timestamp()
        r.metric("scan_to_suricata_alert_s", round(eve_ts - t0, 2))
        r.metric("scan_to_wazuh_alert_s", round(al[0]["_ts"] - t0, 2))
        r.metric("first_signature", al[0]["data"]["alert"]["signature"])
    v, _ = wait(lambda: quarantined("core-a", ip) and quarantined("core-b", ip), 60)
    r.check("active response puts the door controller in quarantine on both cores", v)
    qa = q_time("core-a", ip)
    if qa:
        r.metric("scan_to_quarantine_s", round(qa - t0, 2))
    inc, _ = wait(lambda: [i for i in incidents_touched(t0) if i["src_ip"] == ip], 60)
    r.check("campus-ops opens an incident naming the asset (KP-B1-DOOR-01) with a P1 work order",
            inc and inc[0]["asset"] == "KP-B1-DOOR-01" and inc[0]["work_order"])
    if inc:
        r.metric("scan_to_incident_s", round(datetime.fromisoformat(inc[0]["last_seen"]).timestamp() - t0, 2))
    rc, out = sh(door, "curl -s -m 3 -o /dev/null -w '%{http_code}' --cacert /etc/campus/ca.crt https://10.60.100.10/healthz")
    r.check("while quarantined the controller cannot reach campus-ops", out in ("000", ""), out)
    # degraded mode: the door still decides from its cached list and queues events
    before = door_state(door)["queued"]
    d = swipe(door, "B1-ADMIN", "0451")
    r.check("quarantined controller still decides at the door from its cache (a.moreau granted B1-ADMIN)",
            d["result"] == "granted", d)
    r.check("and queues the event for later", door_state(door)["queued"] == before + 1)
    release(ip)
    v, t = wait(lambda: door_state(door)["queued"] == 0, 30)
    r.check("released: the queued events are delivered", v)
    r.metric("queue_drain_after_release_s", round(t, 2))

    # 2) a lab workstation looks up a known-bad domain
    t0 = time.time()
    inc0 = last_incident_id()
    lab_ip = MODEL["endpoints"]["lab-1"]["ip"]
    reset(lab_ip)
    sh("lab-1", "python3 -c \"import socket,struct;q=struct.pack('!HHHHHH',7,256,1,0,0,0)+b''.join(bytes([len(p)])+p.encode() for p in 'c2.badactor.test'.split('.'))+b'\\0'+struct.pack('!HH',1,1);s=socket.socket(2,2);s.settimeout(2);s.sendto(q,('10.60.100.1',53));print(s.recv(512)[:2])\"")
    al, t = wait(lambda: [a for a in wazuh_alerts(t0, {"100140"}) if a.get("data", {}).get("src_ip") == lab_ip], 60)
    r.check("lab-1 resolving c2.badactor.test: Suricata 9100004 -> Wazuh 100140", al)
    if al:
        r.metric("dns_c2_to_wazuh_s", round(al[0]["_ts"] - t0, 2))
    v, _ = wait(lambda: quarantined("core-a", lab_ip), 30)
    r.check("lab-1 is quarantined at the core", v)
    inc, _ = wait(lambda: [i for i in incidents_touched(t0) if i["src_ip"] == lab_ip], 40)
    r.check("incident opened for lab-1", inc)
    release(lab_ip)

    # 3) password guessing against s.nguyen from the rogue port
    t0 = time.time()
    inc0 = last_incident_id()
    put("rogue", "/tmp/guess.conf", 'ctrl_interface=/run/wpa_rogue\nap_scan=0\nnetwork={\n key_mgmt=IEEE8021X\n eap=PEAP\n'
        ' identity="s.nguyen"\n password="guess"\n phase2="auth=MSCHAPV2"\n eapol_flags=0\n}\n')
    for i in range(6):
        sh("rogue", f"sed -i 's/password=.*/password=\"guess{i}\"/' /tmp/guess.conf; "
                    "timeout 5 wpa_supplicant -D wired -i eth1 -c /tmp/guess.conf >/dev/null 2>&1; true", timeout=20)
    al, t = wait(lambda: wazuh_alerts(t0, {"100162", "100103"}), 60)
    ids_seen = sorted({a["rule"]["id"] for a in al or []})
    r.check("6 wrong passwords for s.nguyen: Wazuh correlates them (RADIUS 100162 and/or NAC 100103, level 10)",
            al, ids_seen)
    r.metric("guessing_rules", ids_seen)
    r.check("the guessing port never left quarantine", nac_state()[port_of("rogue")]["vlan"] == 999)
    inc, _ = wait(lambda: [i for i in incidents_touched(t0) if i["rule_id"] in ("100162", "100103")], 40)
    r.check("password guessing becomes a campus-ops incident", inc)


# --------------------------------------------------------------------------- physical access
def physical(r: Report):
    def dec(door, zone, badge):
        return swipe(door, zone, badge)

    cases = [
        ("door-b2", "B2-OPS", "0453", "granted", "authorized", "security officer into the operations floor"),
        ("door-b2", "B2-OPS", "0451", "denied", "not_authorized", "facility manager has no OPS clearance"),
        ("door-b2", "B2-OPS", "9999", "denied", "unknown_badge", "unknown badge"),
        ("door-b2", "B2-OPS", "0459", "denied", "badge_disabled", "former employee's badge"),
        ("door-b3", "B3-CLINIC", "0454", "granted", "authorized", "clinic staff into the clinic"),
        ("door-b3", "B3-LAB", "0454", "denied", "not_authorized", "clinic staff not cleared for the lab"),
    ]
    for door, zone, badge, res, reason, what in cases:
        d = dec(door, zone, badge)
        r.check(f"door: {what} -> {res} ({reason})", d["result"] == res and d["reason"] == reason, d)
    # two-person zone
    d1 = dec("door-b2", "B2-SECURE", "0453")
    d2 = dec("door-b2", "B2-SECURE", "0453")
    d3 = dec("door-b2", "B2-SECURE", "0457")
    r.check("two-person secure room: first badge waits, same badge again denied, second person opens it",
            (d1["result"], d2["reason"], d3["result"]) == ("pending", "two_person_same_badge", "granted"),
            [d1["result"], d2["reason"], d3["result"]])
    # contractor hours (07:00-17:00 local): shift the controller clock to 22:00
    sh("door-b3", "curl -s -XPOST localhost:8080/clock -d '{\"offset_h\": 0}'")
    _, out = sh("door-b3", "curl -s -XPOST localhost:8080/clock -d '{\"offset_h\": 0}'")
    local_h = datetime.fromisoformat(json.loads(out)["local"]).hour
    to_day = (10 - local_h) % 24
    to_night = (22 - local_h) % 24
    sh("door-b3", f"curl -s -XPOST localhost:8080/clock -d '{{\"offset_h\": {to_day}}}'")
    day = dec("door-b3", "B3-PLANT", "0458")
    sh("door-b3", f"curl -s -XPOST localhost:8080/clock -d '{{\"offset_h\": {to_night}}}'")
    night = dec("door-b3", "B3-PLANT", "0458")
    sh("door-b3", "curl -s -XPOST localhost:8080/clock -d '{\"offset_h\": 0}'")
    r.check("contractor badge opens the utilities plant at 10:00 but not at 22:00",
            day["result"] == "granted" and night["reason"] == "outside_hours", [day["reason"], night["reason"]])
    # forced and held doors -> incidents and work orders
    inc0 = last_incident_id()
    t0 = time.time()
    sh("door-b3", "curl -s -XPOST localhost:8080/force -d '{\"zone\": \"B3-MAG\"}'")
    sh("door-b2", "curl -s -XPOST localhost:8080/held -d '{\"zone\": \"B2-QRA\"}'")
    def both():
        rows = incidents_since(inc0)
        titles = " ".join(i["title"] for i in rows)
        return rows if "forced" in titles and "held" in titles else None
    inc, t = wait(both, 30)
    titles = [i["title"] for i in inc or []]
    r.check("forced magazine door and held QRA door both become incidents with work orders",
            any("forced" in x for x in titles) and any("held" in x for x in titles), titles)
    r.metric("door_event_to_incident_s", round(t, 2))
    # repeated denials -> Wazuh correlation (only the SIEM sees the pattern)
    t0 = time.time()
    for _ in range(3):
        dec("door-b2", "B2-SECURE", "0455")
    al, _ = wait(lambda: wazuh_alerts(t0, {"100124"}), 40)
    r.check("one badge denied 3 times in 2 minutes: Wazuh rule 100124 (level 10)", al)
    # suspension propagates to the doors
    code, _ = api("POST", f"/api/people/{TECH}/suspend", SECURITY, {"reason": "lost badge"})
    t0 = time.time()
    v, t = wait(lambda: dec("door-b3", "B3-PLANT", "0456")["reason"] == "badge_disabled", 40, every=1)
    r.check("security officer suspends m.lavoie: the B3 door refuses the badge after its next sync", code == 200 and v)
    r.metric("suspension_to_door_s", round(t, 2))
    code2, _ = api("POST", f"/api/people/{TECH}/reinstate", SECURITY)
    code3, _ = api("POST", f"/api/people/{TECH}/suspend", VIEWER)
    r.check("a viewer may not suspend anyone (403)", code3 == 403, code3)
    wait(lambda: dec("door-b3", "B3-PLANT", "0456")["result"] == "granted", 40, every=2)

    # campus-ops down: doors keep working and catch up afterwards
    door = "door-b2"
    seq0 = door_state(door)["seq"]
    sh("campus-ops", "supervisorctl stop campus-ops")
    t_down = time.time()
    results = [dec(door, "B2-OPS", "0453")["result"] for _ in range(20)]
    q = door_state(door)["queued"]
    r.check("campus-ops stopped: 20 badge swipes still decided at the door (all granted)", results.count("granted") == 20)
    r.check("all 20 events are queued at the controller", q >= 20, q)
    time.sleep(max(0, 30 - (time.time() - t_down)))
    sh("campus-ops", "supervisorctl start campus-ops")
    t_up = time.time()
    v, t = wait(lambda: door_state(door)["queued"] == 0, 90)
    r.check("campus-ops back: the queue drains", v)
    r.metric("outage_queue_drain_s", round(t, 2))
    code, rows = api("GET", "/api/access-events?since_id=0", SECURITY)
    seqs = [e["seq"] for e in rows if e["door"] == "KP-B2-DOOR-01" and e["seq"] > seq0]
    r.check("every queued event arrived exactly once (no loss, no duplicates)",
            sorted(seqs) == list(range(seq0 + 1, seq0 + 21)) or (len(seqs) == len(set(seqs)) and len(seqs) >= 20),
            {"got": len(seqs), "unique": len(set(seqs))})
