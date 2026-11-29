"""Facilities scenarios: environmental alarms, outages, work-order lifecycle with RBAC,
inspections, audit integrity."""
from __future__ import annotations

import json
import time

from lab import Report, api, put, sh, wait

MANAGER, SECURITY, TECH, VIEWER, CONTRACTOR = "a.moreau", "j.tremblay", "m.lavoie", "s.nguyen", "t.contract"


def open_alarms() -> list[dict]:
    code, rows = api("GET", "/api/alarms", MANAGER)
    return rows if code == 200 else []


def alarm(asset: str, kind: str, metric: str | None = None):
    return [a for a in open_alarms() if a["asset"] == asset and a["kind"] == kind and (metric is None or a["metric"] == metric)]


def wo(wo_id: int) -> dict:
    code, rows = api("GET", "/api/work-orders", MANAGER)
    return next((w for w in rows if w["id"] == wo_id), {})


def override(node: str, values: dict):
    put(node, "/run/campus/override.json", json.dumps(values))


def facilities(r: Report):
    # clinic vaccine fridge too warm -> critical alarm, P1 work order; back in range -> cleared
    override("fridge-b3", {"fridge_c": 9.4})
    t0 = time.time()
    a, t = wait(lambda: alarm("KP-B3-FRIDGE-01", "threshold", "fridge_c"), 30)
    r.check("vaccine fridge at 9.4 C (limit 2-8): critical alarm in the clinic", a and a[0]["severity"] == "critical")
    r.metric("fridge_breach_to_alarm_s", round(t, 2))
    r.check("and a P1 work order", a and wo(a[0]["work_order"]).get("priority") == "P1")
    override("fridge-b3", {"fridge_c": 4.6})
    v, _ = wait(lambda: not alarm("KP-B3-FRIDGE-01", "threshold", "fridge_c"), 30)
    r.check("fridge back to 4.6 C: alarm cleared (the work order stays for the technician)", v)

    # utilities plant: boiler over pressure (critical in the utilities profile)
    override("meter-b3", {"boiler_bar": 2.9})
    a, _ = wait(lambda: alarm("KP-B3-METER-01", "threshold", "boiler_bar"), 30)
    r.check("boiler at 2.9 bar (limit 1.0-2.5): critical alarm in the utilities plant", a)
    override("meter-b3", {})

    # device goes silent -> offline alarm after 30 s; comes back -> cleared
    sh("hvac-b1", "supervisorctl stop device")
    t0 = time.time()
    a, t = wait(lambda: alarm("KP-B1-AHU-01", "offline"), 90)
    r.check("B1 air handler stops reporting: offline alarm and P2 work order", a and wo(a[0]["work_order"]).get("priority") == "P2")
    r.metric("silence_to_offline_alarm_s", round(t, 2))
    sh("hvac-b1", "supervisorctl start device")
    v, t = wait(lambda: not alarm("KP-B1-AHU-01", "offline"), 40)
    r.check("it reports again: offline alarm cleared", v)

    # mains loss: generator does not start -> P1 after 20 s; generator starts -> recovered
    override("meter-b3", {"feeder_load_pct": 0})
    override("gen-b3", {"generator_state": 0})
    t0 = time.time()
    a, t = wait(lambda: alarm("KP-B3-METER-01", "mains_lost"), 30)
    r.check("mains lost on the B3 feeder: mains alarm", a)
    g, t = wait(lambda: alarm("KP-B3-GEN-01", "generator_failed"), 60)
    r.check("generator still stopped 20 s later: 'generator failed to start' P1", g and wo(g[0]["work_order"]).get("priority") == "P1")
    r.metric("mains_loss_to_generator_failed_s", round(time.time() - t0, 2))
    override("gen-b3", {"generator_state": 1})
    override("meter-b3", {})
    v, _ = wait(lambda: not alarm("KP-B3-METER-01", "mains_lost"), 40)
    r.check("feeder restored: mains alarm cleared", v)
    v, _ = wait(lambda: not alarm("KP-B3-GEN-01", "generator_failed"), 30)
    r.check("generator running and mains back: generator alarm cleared", v)
    override("gen-b3", {})

    # work-order lifecycle and role checks
    code, body = api("POST", "/api/work-orders", MANAGER, {"title": "Replace door closer, B1 admin", "priority": "P3",
                                                          "asset": "KP-B1-DOOR-01"})
    r.check("facility manager creates a work order", code == 200)
    wid = body["id"]
    code, _ = api("POST", "/api/work-orders", VIEWER, {"title": "x", "priority": "P3"})
    r.check("a viewer cannot create work orders (403)", code == 403, code)
    code, _ = api("POST", f"/api/work-orders/{wid}/close", MANAGER)
    r.check("cannot close an order that was never worked (409)", code == 409, code)
    code, _ = api("POST", f"/api/work-orders/{wid}/assign", MANAGER, {"to": TECH})
    r.check("manager assigns it to the technician", code == 200)
    code, _ = api("POST", f"/api/work-orders/{wid}/start", "k.singh")
    r.check("someone else cannot start the technician's order (403)", code == 403, code)
    code, _ = api("POST", f"/api/work-orders/{wid}/start", TECH)
    r.check("technician starts it", code == 200)
    code, _ = api("POST", f"/api/work-orders/{wid}/complete", TECH, {})
    r.check("completion without a note is refused (409)", code == 409, code)
    code, _ = api("POST", f"/api/work-orders/{wid}/complete", TECH, {"note": "closer replaced, door tested"})
    r.check("technician completes it with a note", code == 200)
    code, _ = api("POST", f"/api/work-orders/{wid}/verify", TECH)
    r.check("technician cannot verify their own work (403, separation of duties)", code == 403, code)
    code, _ = api("POST", f"/api/work-orders/{wid}/verify", MANAGER)
    code2, _ = api("POST", f"/api/work-orders/{wid}/close", MANAGER)
    r.check("manager verifies and closes it", code == 200 and code2 == 200 and wo(wid)["status"] == "closed")
    # contractor: sees only own orders, only in the zones they are cleared for
    code, rows = api("GET", "/api/work-orders", CONTRACTOR)
    r.check("contractor sees only work orders assigned to them", code == 200 and all(w["assigned_to"] == CONTRACTOR for w in rows), [w["assigned_to"] for w in rows])
    _, b1 = api("POST", "/api/work-orders", MANAGER, {"title": "Boiler service", "priority": "P3", "asset": "KP-B3-BLR-01"})
    _, b2 = api("POST", "/api/work-orders", MANAGER, {"title": "Lobby light", "priority": "P4", "asset": "KP-B1-EL-01"})
    api("POST", f"/api/work-orders/{b1['id']}/assign", MANAGER, {"to": CONTRACTOR})
    api("POST", f"/api/work-orders/{b2['id']}/assign", MANAGER, {"to": CONTRACTOR})
    c1, _ = api("POST", f"/api/work-orders/{b1['id']}/start", CONTRACTOR)
    c2, _ = api("POST", f"/api/work-orders/{b2['id']}/start", CONTRACTOR)
    r.check("contractor can work the boiler order in B3-PLANT but not one in the B1 lobby (403)", c1 == 200 and c2 == 403,
            [c1, c2])

    # inspections: make two of them overdue (time passing), as earlier runs may have done them all
    sh("db", "su postgres -c \"psql -tA -d campus_ops -c \\\"UPDATE inspections SET next_due = now() - interval '1 day' "
             "WHERE id IN (SELECT id FROM inspections ORDER BY id LIMIT 2)\\\"\"")
    code, due = api("GET", "/api/inspections?due=true", TECH)
    r.check("overdue inspections are listed", code == 200 and len(due) > 0, len(due) if due else due)
    if due:
        ins = due[0]
        code, body = api("POST", f"/api/inspections/{ins['id']}/complete", TECH, {"result": "pass"})
        r.check(f"technician records '{ins['name']}': next due date moves {ins['every_days']} days ahead",
                code == 200 and body["next_due"] > ins["next_due"], body)
        code, body = api("POST", f"/api/inspections/{due[-1]['id']}/complete", TECH, {"result": "fail"})
        _, rows = api("GET", "/api/work-orders", MANAGER)
        r.check("a failed inspection opens a corrective work order",
                any(w["title"].startswith("Inspection failed") for w in rows))
    code, _ = api("POST", "/api/inspections/1/complete", VIEWER, {})
    r.check("a viewer cannot record inspections (403)", code == 403, code)

    # audit trail integrity: tamper with one row, the chain shows where
    code, v = api("GET", "/api/audit/verify", MANAGER)
    r.check(f"audit chain verifies ({v.get('entries')} entries)", code == 200 and v["ok"], v)
    r.metric("audit_entries", v.get("entries"))
    q = "psql -tA -d campus_ops -c"
    _, orig = sh("db", f"su postgres -c \"{q} \\\"SELECT details FROM audit WHERE seq=5\\\"\"")
    sh("db", f"su postgres -c \"{q} \\\"UPDATE audit SET details = jsonb_set(details, '{{tampered}}', 'true') WHERE seq=5\\\"\"")
    code, v2 = api("GET", "/api/audit/verify", MANAGER)
    r.check("one audit row edited in the database: verification fails at that row", not v2["ok"] and v2["broken_at"] == 5, v2)
    sh("db", f"su postgres -c \"{q} \\\"UPDATE audit SET details = details - 'tampered' WHERE seq=5\\\"\"")
    code, v3 = api("GET", "/api/audit/verify", MANAGER)
    r.check("row put back: chain verifies again", v3["ok"], v3)
    code, rep = api("GET", "/api/reports/lifecycle", MANAGER)
    r.check("lifecycle report available", code == 200)
    r.metric("lifecycle", rep)
