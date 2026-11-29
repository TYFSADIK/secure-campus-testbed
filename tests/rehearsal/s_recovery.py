"""Recovery scenarios, measured by probes running inside the endpoints every 0.2 s."""
from __future__ import annotations

import json
import subprocess
import time

from lab import ROOT, Report, api, put, sh, wait, wazuh_alerts

WATCHERS = {
    # name: (node, kind, target)
    "staff-https": ("staff-1", "https", "10.60.100.10"),
    "clinic-https": ("clinic-1", "https", "10.60.100.10"),
    "ops-dns": ("ops-1", "dns", "campus-ops.kp.campus.test@10.60.100.1"),
    "lab-internet": ("lab-1", "tcp", "198.51.100.10:443"),
    "door-b3-https": ("door-b3", "https", "10.60.100.10"),
    "vpn-staff-https": ("vpn-staff", "https", "10.60.100.10"),
}
CORE_LINKS = "b1 b2 b3 peer wan"


def start_watchers():
    for name, (node, kind, target) in WATCHERS.items():
        sh(node, f"pkill -f '[p]robe.py watch {name} '; rm -f /var/log/campus/watch-{name}.log")
        subprocess.run(["docker", "exec", "-d", f"kp-{node}", "python3", "/opt/campus/probe.py", "watch", name, kind,
                        target], check=True)
    time.sleep(3)


def stop_watchers():
    for name, (node, _, _) in WATCHERS.items():
        sh(node, f"pkill -f '[p]robe.py watch {name} '")


def probe_rows(node: str, name: str) -> list[tuple[float, str]]:
    _, out = sh(node, f"cat /var/log/campus/watch-{name}.log 2>/dev/null")
    rows = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] in ("ok", "fail"):
            rows.append((float(parts[0]), parts[1]))
    return rows


def outages(t0: float, t1: float) -> dict:
    """Longest run of failed probes per watcher between t0 and t1, in seconds."""
    res = {}
    for name, (node, _, _) in WATCHERS.items():
        rows = [x for x in probe_rows(node, name) if t0 <= x[0] <= t1]
        longest, start, fails = 0.0, None, 0
        for ts, st in rows:
            if st == "fail":
                fails += 1
                start = start or ts
            elif start is not None:
                longest = max(longest, ts - start)
                start = None
        if start is not None:
            longest = max(longest, rows[-1][0] - start)
        ok = sum(1 for _, s in rows if s == "ok")
        res[name] = {"longest_outage_s": round(longest, 1), "probes": len(rows),
                     "availability": round(100 * ok / len(rows), 2) if rows else None}
    return res


def all_ok(names=None, after: float = 0) -> bool:
    """The last five probes of every watcher succeeded, and all were sent after `after`."""
    for name, (node, _, _) in WATCHERS.items():
        if names and name not in names:
            continue
        rows = [x for x in probe_rows(node, name) if x[0] > after][-5:]
        if len(rows) < 5 or any(st == "fail" for _, st in rows) or time.time() - rows[-1][0] > 3:
            return False
    return True


def recovery(r: Report):
    for c in ("core-a", "core-b"):   # start clean: earlier scenarios quarantine some of the probers
        sh(c, "nft flush set inet campus quarantine; rm -rf /var/lib/campus/released")
    start_watchers()
    v, _ = wait(lambda: all_ok(), 60)
    r.check("baseline: every probe healthy before the failures", v)

    # 1) core-a loses power: links drop, processes freeze
    t0 = time.time()
    sh("core-a", f"for i in {CORE_LINKS}; do ip link set $i down; done")
    subprocess.run(["docker", "pause", "kp-core-a"], check=True)
    v, t = wait(lambda: all_ok(after=t0 + 1), 120, every=1)
    r.check("core-a powered off: core-b takes every gateway (VRRP) and STP reroutes all three buildings, "
            "VPN users included", v)
    time.sleep(5)
    _, vips = sh("core-b", "ip -4 -o addr | grep -c '\\.1/24'")
    r.check("core-b holds the gateway addresses", int(vips or 0) >= 13, vips)
    o = outages(t0, time.time())
    r.metric("core_a_loss", o)
    # 2) core-a returns and takes over again after its 15 s preempt delay
    t1 = time.time()
    subprocess.run(["docker", "unpause", "kp-core-a"], check=True)
    # power returns: links come up and the core runs its boot-time network script again
    # (links going down deleted its default route, as on real hardware)
    sh("core-a", f"for i in {CORE_LINKS}; do ip link set $i up; done; /opt/campus/net.sh")
    v, _ = wait(lambda: "10.60.20.1/" in sh("core-a", "ip -4 -o addr show br0.20")[1], 90, every=1)
    time.sleep(10)
    wait(lambda: all_ok(after=time.time() - 2), 90, every=1)
    r.check("core-a back: it takes the gateways back (preempt)", v)
    ret = outages(t1, time.time())
    r.metric("core_a_return", ret)
    r.check("every probe, the VPN user's included, was back within 60 s of core-a returning",
            all(x["longest_outage_s"] < 60 for x in ret.values()), {k: x["longest_outage_s"] for k, x in ret.items()})

    # 3) building uplink cut: sw-b3 loses its link to core-a
    time.sleep(5)
    t2 = time.time()
    sh("sw-b3", "ip link set u1 down")
    v, _ = wait(lambda: all_ok(["clinic-https", "lab-internet", "door-b3-https"], after=t2 + 1), 90, every=1)
    r.check("sw-b3 uplink to core-a cut: B3 traffic moves to the core-b uplink", v)
    r.metric("b3_uplink_cut", {k: x for k, x in outages(t2, time.time()).items()
                               if k in ("clinic-https", "lab-internet", "door-b3-https")})
    t3 = time.time()
    sh("sw-b3", "ip link set u1 up")
    time.sleep(15)
    wait(lambda: all_ok(after=t3 + 12), 60, every=1)
    r.metric("b3_uplink_restored", {k: x for k, x in outages(t3, time.time()).items()
                                    if k in ("clinic-https", "lab-internet", "door-b3-https")})

    # 4) firewall configuration lost on the active core
    time.sleep(3)
    sh("core-a", "nft flush ruleset")
    rc, out = sh("guest-1", "python3 /opt/campus/probe.py matrix <<< '[{\"ip\":\"10.60.20.51\",\"proto\":\"tcp\",\"port\":22}]'")
    r.check("with the ruleset flushed a guest can reach a staff workstation (the test sees the breach)",
            '"allow"' in out, out)
    _, drift = sh("core-a", "/opt/campus/drift.sh")
    r.check("drift check on core-a reports the live firewall differs from the rendered one", "DRIFT" in drift, drift)
    t4 = time.time()
    p = subprocess.run([str(ROOT / "local" / "rehearse.sh"), "ansible", "--limit", "cores"], capture_output=True, text=True)
    took = time.time() - t4
    rc, out = sh("guest-1", "python3 /opt/campus/probe.py matrix <<< '[{\"ip\":\"10.60.20.51\",\"proto\":\"tcp\",\"port\":22}]'")
    r.check("Ansible restores the ruleset; the guest is blocked again", p.returncode == 0 and '"deny"' in out, out)
    r.metric("firewall_restore_by_ansible_s", round(took, 1))
    _, drift = sh("core-a", "/opt/campus/drift.sh")
    r.check("drift check is clean again", "OK" in drift, drift)

    # 5) database lost: restore from the backup in the other building
    code, b = api("POST", "/api/backups/run", "n.okafor")
    r.check("backup to the B2 store", code == 200, b)
    q = lambda sql: sh("db", f"su postgres -c \"psql -tA -d campus_ops -c \\\"{sql}\\\"\"")[1]
    before = {t: q(f"SELECT count(*) FROM {t}") for t in ("work_orders", "access_events", "audit", "incidents")}
    api("POST", "/api/work-orders", "a.moreau", {"title": "written after the last backup", "priority": "P4"})
    t5 = time.time()
    q("DROP SCHEMA public CASCADE; CREATE SCHEMA public AUTHORIZATION pg_database_owner")
    code, _ = api("GET", "/api/work-orders", "a.moreau")
    r.check("tables dropped: campus-ops cannot serve work orders", code >= 500, code)
    _, out = sh("campus-ops", "/opt/campus/restore.sh latest", timeout=180)
    res = json.loads(out.splitlines()[-1]) if out.strip().startswith("{") or "restored" in out else {}
    v, t = wait(lambda: api("GET", "/api/work-orders", "a.moreau")[0] == 200, 60)
    rto = time.time() - t5
    after = {t: q(f"SELECT count(*) FROM {t}") for t in before}
    # the backup's own audit entry (with the dump's SHA-256) is written after the dump
    expect = {**before, "audit": str(int(before["audit"]) - 1)}
    r.check("restored from the newest backup: row counts match the backup", after == expect,
            {"before": before, "after": after})
    _, rows = api("GET", "/api/work-orders", "a.moreau")
    r.check("the order written after the backup is gone (that is the recovery point)",
            not any(w["title"] == "written after the last backup" for w in rows))
    code, v = api("GET", "/api/audit/verify", "a.moreau")
    r.check("audit chain verifies after the restore", v.get("ok"), v)
    r.metric("db_restore", {"restore_script_ms": res.get("ms"), "rto_s": round(rto, 1), "backup": res.get("restored")})

    # 6) SIEM down for 60 s: agent events wait in the agent buffer, syslog over UDP does not
    sh("wazuh", "supervisorctl stop wazuh-manager", timeout=120)
    t6 = time.time()
    tag = str(int(t6))[-5:]
    put("rogue", "/tmp/o.conf", f'ctrl_interface=/run/wpa_o\nap_scan=0\nnetwork={{\n key_mgmt=IEEE8021X\n eap=PEAP\n'
        f' identity="outage{tag}"\n password="x"\n phase2="auth=MSCHAPV2"\n eapol_flags=0\n}}\n')
    for _ in range(3):
        sh("rogue", "timeout 5 wpa_supplicant -D wired -i eth1 -c /tmp/o.conf >/dev/null 2>&1; true", timeout=20)
    time.sleep(max(0, 60 - (time.time() - t6)))
    sh("wazuh", "supervisorctl start wazuh-manager", timeout=120)
    al, t = wait(lambda: [a for a in wazuh_alerts(t6, {"100161"}) if f"outage{tag}" in a["rule"]["description"]], 180, every=3)
    r.check("RADIUS rejects logged while the SIEM was down arrive after it restarts (agent buffer)", al)
    r.metric("siem_outage", {"buffered_alerts_delivered": len(al or []), "delivery_after_restart_s": round(t, 1)})
    r.note("Switch and door syslog is UDP: events sent while the manager is down are lost. "
           "campus-ops still has every door event; the NAC agent keeps its own JSON log on the switch.")
    stop_watchers()


def ansible_idempotence(r: Report):
    # first run puts back what the scenarios changed on purpose (supplicant files, the
    # rogue's address); the second run must then find nothing to do
    subprocess.run([str(ROOT / "local" / "rehearse.sh"), "ansible"], capture_output=True, text=True)
    t0 = time.time()
    p = subprocess.run([str(ROOT / "local" / "rehearse.sh"), "ansible"], capture_output=True, text=True)
    recap = [l for l in p.stdout.splitlines() if " : ok=" in l]
    changed = sum(int(l.split("changed=")[1].split()[0]) for l in recap)
    failed = sum(int(l.split("failed=")[1].split()[0]) for l in recap)
    r.check(f"second Ansible run over all {len(recap)} hosts changes nothing and fails nothing",
            p.returncode == 0 and changed == 0 and failed == 0, {"changed": changed, "failed": failed})
    r.metric("ansible_full_run_s", round(time.time() - t0, 1))
    r.metric("ansible_hosts", len(recap))
