"""Kestrel Point campus-ops: facilities, physical security and incident service.

One service holds the asset register, zones and their facility profiles, people and
badges, work orders, inspections, sensor alarms, door events and security incidents,
with role-based access and a hash-chained audit trail. Doors, sensors and Wazuh talk
to it over HTTPS with their own tokens.
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import subprocess
import threading
import time
import urllib.request
import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Body, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse

from . import rules
from .store import audit, db, init_schema, verify_audit

MODEL = json.loads(Path(os.environ.get("CAMPUS_MODEL", "/etc/campus/model.json")).read_text())
SEED = os.environ.get("CAMPUS_TOKEN_SEED", "")
PROFILES = MODEL["profiles"]
BACKUP_URL = os.environ.get("CAMPUS_BACKUP_URL", "https://10.60.100.21:8443")
BACKUP_EVERY = int(os.environ.get("CAMPUS_BACKUP_EVERY_S", "120"))
OFFLINE_AFTER = int(os.environ.get("CAMPUS_OFFLINE_AFTER_S", "30"))
CA = os.environ.get("CAMPUS_CA", "/etc/campus/ca.crt")

app = FastAPI(title="Kestrel Point campus-ops", version="1.0")
STATE = {"last_backup": None, "last_backup_name": None, "backup_error": None, "mains_lost_since": None,
         "started": time.time()}


def now() -> datetime:
    return datetime.now(timezone.utc)


def token_for(principal: str) -> str:
    return hashlib.sha256(f"{SEED}:{principal}".encode()).hexdigest()


# ------------------------------------------------------------------ seed
def seed():
    init_schema()
    endpoints_by_asset = {e["asset"]: e for e in MODEL["endpoints"].values() if e.get("asset")}
    with db() as c:
        for zid, z in MODEL["zones"].items():
            c.execute("""INSERT INTO zones (id, name, building, profile, security, two_person)
                         VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name,
                         profile=EXCLUDED.profile, security=EXCLUDED.security, two_person=EXCLUDED.two_person""",
                      (zid, z["name"], z["building"], z["profile"], z["security"], bool(z.get("two_person"))))
        for aid, a in MODEL["assets"].items():
            ep = endpoints_by_asset.get(aid, {})
            c.execute("""INSERT INTO assets (id, type, zone, criticality, networked, hostname, ip, mac, vlan)
                         VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (id) DO UPDATE SET type=EXCLUDED.type,
                         zone=EXCLUDED.zone, criticality=EXCLUDED.criticality, networked=EXCLUDED.networked,
                         hostname=EXCLUDED.hostname, ip=EXCLUDED.ip, mac=EXCLUDED.mac, vlan=EXCLUDED.vlan""",
                      (aid, a["type"], a["zone"], a["criticality"], a["networked"],
                       ep.get("name") or a.get("hostname"), ep.get("ip"), ep.get("mac"), ep.get("vlan")))
        for uid, p in MODEL["people"].items():
            status = p.get("status", "active")
            c.execute("""INSERT INTO people (uid, name, dept, roles, badge, zones, hours, status)
                         VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (uid) DO UPDATE SET name=EXCLUDED.name,
                         dept=EXCLUDED.dept, roles=EXCLUDED.roles, badge=EXCLUDED.badge, zones=EXCLUDED.zones,
                         hours=EXCLUDED.hours, status=CASE WHEN EXCLUDED.status='disabled' THEN 'disabled'
                         ELSE people.status END""",
                      (uid, p["name"], p["dept"], p["roles"], p["badge"], p["zones"], p.get("hours"), status))
        assets = [dict(id=k, **{x: v[x] for x in ("type", "zone")}) for k, v in MODEL["assets"].items()]
        t = now()
        for ins in rules.inspections_for(assets, MODEL["zones"], PROFILES):
            h = int(hashlib.sha256(f"{ins['asset']}/{ins['rule_id']}".encode()).hexdigest()[:4], 16) / 0xFFFF
            due = t + timedelta(days=ins["every_days"] * (h * 1.2 - 0.2))  # about 1 in 6 starts overdue
            c.execute("""INSERT INTO inspections (asset, rule_id, name, every_days, next_due)
                         VALUES (%s,%s,%s,%s,%s) ON CONFLICT (asset, rule_id) DO NOTHING""",
                      (ins["asset"], ins["rule_id"], ins["name"], ins["every_days"], due))
        if not c.execute("SELECT 1 FROM audit LIMIT 1").fetchone():
            audit(c, "system", "seed", "campus", {"zones": len(MODEL["zones"]), "assets": len(MODEL["assets"]),
                                                  "people": len(MODEL["people"])})


# ------------------------------------------------------------------ auth
class Principal:
    def __init__(self, name: str, roles: list[str], asset: str | None = None):
        self.name, self.roles, self.asset = name, roles, asset

    def need(self, perm: str):
        if not rules.allowed(self.roles, perm):
            raise HTTPException(403, f"{self.name} lacks {perm}")


_tokens: dict[str, Principal] = {}


def _load_tokens():
    _tokens.clear()
    for uid, p in MODEL["people"].items():
        _tokens[token_for(uid)] = Principal(uid, list(p["roles"]))
    for e in MODEL["endpoints"].values():
        if e.get("asset"):
            _tokens[token_for(f"device:{e['asset']}")] = Principal(f"device:{e['asset']}", ["device"], e["asset"])
    _tokens[token_for("wazuh")] = Principal("wazuh", ["siem"])


def principal(authorization: str = Header(default=""), request: Request = None) -> Principal:
    tok = authorization.removeprefix("Bearer ").strip() or (request.cookies.get("kp_token") if request else "")
    p = _tokens.get(tok or "")
    if not p:
        raise HTTPException(401, "missing or unknown token")
    if not p.name.startswith(("device:", "wazuh")):
        with db() as c:
            row = c.execute("SELECT status FROM people WHERE uid=%s", (p.name,)).fetchone()
        if not row or row["status"] != "active":
            raise HTTPException(401, "account disabled")
    return p


# ------------------------------------------------------------------ helpers
def open_work_order(c, title, kind, priority, source, actor, asset=None, zone=None, assigned_to=None):
    if asset and not zone:
        r = c.execute("SELECT zone FROM assets WHERE id=%s", (asset,)).fetchone()
        zone = r["zone"] if r else None
    status = "assigned" if assigned_to else "open"
    wo = c.execute("""INSERT INTO work_orders (title, kind, priority, status, asset, zone, source, created_by, assigned_to)
                      VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id""",
                   (title, kind, priority, status, asset, zone, source, actor, assigned_to)).fetchone()["id"]
    audit(c, actor, "wo.create", f"wo:{wo}", {"title": title, "priority": priority, "kind": kind, "asset": asset})
    return wo


def open_alarm(c, asset: str, kind: str, metric: str | None, value, limit: str, severity: str, title: str,
               priority: str, actor: str) -> int | None:
    row = c.execute("SELECT id FROM alarms WHERE asset=%s AND kind=%s AND coalesce(metric,'')=%s AND cleared IS NULL",
                    (asset, kind, metric or "")).fetchone()
    if row:
        return None
    zone = c.execute("SELECT zone FROM assets WHERE id=%s", (asset,)).fetchone()["zone"]
    wo = open_work_order(c, title, "alarm", priority, kind, actor, asset, zone)
    c.execute("""INSERT INTO alarms (asset, zone, kind, metric, value, limit_text, severity, work_order)
                 VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""", (asset, zone, kind, metric, value, limit, severity, wo))
    c.execute("UPDATE assets SET status='alarm' WHERE id=%s", (asset,))
    audit(c, actor, "alarm.open", f"asset:{asset}", {"kind": kind, "metric": metric, "value": value,
                                                      "limit": limit, "wo": wo})
    return wo


def clear_alarm(c, asset: str, kind: str, metric: str | None, actor: str):
    r = c.execute("""UPDATE alarms SET cleared=now() WHERE asset=%s AND kind=%s AND coalesce(metric,'')=%s
                     AND cleared IS NULL RETURNING id""", (asset, kind, metric or "")).fetchone()
    if r:
        left = c.execute("SELECT 1 FROM alarms WHERE asset=%s AND cleared IS NULL", (asset,)).fetchone()
        if not left:
            c.execute("UPDATE assets SET status='ok' WHERE id=%s", (asset,))
        audit(c, actor, "alarm.clear", f"asset:{asset}", {"kind": kind, "metric": metric})


def zone_profile(c, asset: str) -> tuple[dict, dict]:
    a = c.execute("SELECT a.*, z.profile FROM assets a JOIN zones z ON z.id=a.zone WHERE a.id=%s", (asset,)).fetchone()
    return a, PROFILES[a["profile"]]


# ------------------------------------------------------------------ health
@app.get("/healthz")
def healthz():
    try:
        with db() as c:
            c.execute("SELECT 1")
        dbok = True
    except Exception:
        dbok = False
    age = time.time() - STATE["last_backup"] if STATE["last_backup"] else None
    return JSONResponse({"ok": dbok, "db": dbok, "last_backup_age_s": age, "backup_error": STATE["backup_error"]},
                        status_code=200 if dbok else 503)


# ------------------------------------------------------------------ devices
@app.post("/api/readings")
def post_readings(body: dict = Body(...), p: Principal = Depends(principal)):
    """A sensor reports {metric: value, ...}. Limits come from the zone's profile."""
    p.need("device.report")
    asset = p.asset
    readings = body.get("readings", {})
    actor = p.name
    with db() as c:
        a, prof = zone_profile(c, asset)
        c.execute("UPDATE assets SET last_seen=now(), status=CASE WHEN status='offline' THEN 'ok' ELSE status END WHERE id=%s",
                  (asset,))
        clear_alarm(c, asset, "offline", None, actor)
        for metric, value in readings.items():
            value = float(value)
            c.execute("INSERT INTO readings (asset, metric, value) VALUES (%s,%s,%s)", (asset, metric, value))
            b = rules.evaluate(prof, metric, value)
            if b:
                title = f"{metric} {value:g} {b.limit} at {asset} ({a['zone']})"
                open_alarm(c, asset, "threshold", metric, value, b.limit, "critical" if b.critical else "warning",
                           title, rules.priority_for(b, a["criticality"]), actor)
            else:
                clear_alarm(c, asset, "threshold", metric, actor)
    return {"ok": True}


@app.post("/api/heartbeat")
def heartbeat(p: Principal = Depends(principal)):
    p.need("device.report")
    with db() as c:
        c.execute("UPDATE assets SET last_seen=now(), status=CASE WHEN status='offline' THEN 'ok' ELSE status END WHERE id=%s",
                  (p.asset,))
        clear_alarm(c, p.asset, "offline", None, p.name)
    return {"ok": True}


@app.get("/api/doors/{asset}/access-list")
def access_list(asset: str, p: Principal = Depends(principal)):
    """What a door controller needs to decide on its own when campus-ops is down."""
    p.need("door.sync")
    if p.asset != asset:
        raise HTTPException(403, "a door only reads its own list")
    controls = MODEL["assets"][asset].get("controls") or [MODEL["assets"][asset]["zone"]]
    with db() as c:
        people = c.execute("SELECT uid, badge, zones, hours, status FROM people WHERE badge IS NOT NULL").fetchall()
        zones = {z["id"]: z for z in c.execute("SELECT id, two_person, security FROM zones WHERE id = ANY(%s)",
                                               (controls,)).fetchall()}
        c.execute("UPDATE assets SET last_seen=now(), status=CASE WHEN status='offline' THEN 'ok' ELSE status END WHERE id=%s",
                  (asset,))
        clear_alarm(c, asset, "offline", None, p.name)
    return {"door": asset, "issued": now().isoformat(), "zones": zones,
            "badges": {r["badge"]: {"uid": r["uid"], "badge": r["badge"], "status": r["status"], "hours": r["hours"],
                                    "zones": [z for z in r["zones"] if z in controls]} for r in people}}


@app.post("/api/access-events")
def access_events(body: dict = Body(...), p: Principal = Depends(principal)):
    """Door events, batched and idempotent (door, seq): a replay after an outage is safe."""
    p.need("door.events")
    acked, new = [], 0
    with db() as c:
        for e in body.get("events", []):
            r = c.execute("""INSERT INTO access_events (door, seq, ts, zone, badge, uid, result, reason)
                             VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (door, seq) DO NOTHING RETURNING id""",
                          (p.asset, e["seq"], e["ts"], e["zone"], e.get("badge"), e.get("uid"), e["result"],
                           e.get("reason"))).fetchone()
            acked.append(e["seq"])
            if not r:
                continue
            new += 1
            serious = e["result"] in ("forced", "held") or e.get("reason") in ("badge_disabled",)
            if serious:
                title = {"forced": f"Door forced open: {e['zone']}", "held": f"Door held open: {e['zone']}"}.get(
                    e["result"], f"Disabled badge {e.get('badge')} presented at {e['zone']}")
                level = 8 if e["result"] == "held" else 10
                key = f"door:{p.asset}:{e['zone']}:{e['result']}:{e.get('reason')}:{e.get('badge')}"
                dup = c.execute("SELECT id FROM incidents WHERE dedupe_key=%s AND ts > now() - interval '10 minutes'",
                                (key,)).fetchone()
                if dup:   # the same badge or door again: one incident, counted
                    c.execute("""UPDATE incidents SET last_seen=now(), details = jsonb_set(details, '{repeats}',
                                 to_jsonb(coalesce((details->>'repeats')::int,0)+1)) WHERE id=%s""", (dup["id"],))
                    continue
                inc = c.execute("""INSERT INTO incidents (source, rule_id, level, title, asset, zone, details, dedupe_key)
                                   VALUES ('door', %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                                (e["result"], level, title, p.asset, e["zone"], json.dumps(e), key)).fetchone()["id"]
                wo = open_work_order(c, title, "security", "P1" if level >= 10 else "P2", "door", p.name, p.asset, e["zone"])
                c.execute("UPDATE incidents SET work_order=%s WHERE id=%s", (wo, inc))
                audit(c, p.name, "incident.open", f"incident:{inc}", {"title": title, "wo": wo})
            c.execute("UPDATE assets SET last_seen=now() WHERE id=%s", (p.asset,))
        if new:
            audit(c, p.name, "access.events", f"asset:{p.asset}", {"received": new})
    return {"acked": acked, "new": new}


# ------------------------------------------------------------------ SIEM
def asset_for_ip(c, ip: str | None):
    if not ip:
        return None
    r = c.execute("SELECT id, zone FROM assets WHERE ip=%s", (ip,)).fetchone()
    return r


# Door events come straight from the controllers; Wazuh only adds what it alone can see
# (the repeated-denial correlation, rule 100124).
DOOR_RULES_HANDLED_HERE = {"100120", "100121", "100122", "100123"}


@app.post("/api/integrations/wazuh")
def wazuh_alert(alert: dict = Body(...), p: Principal = Depends(principal)):
    """Wazuh integration: level 8+ alerts become incidents; level 10+ also open a P1 security work order."""
    p.need("incident.ingest")
    rule = alert.get("rule", {})
    if str(rule.get("id")) in DOOR_RULES_HANDLED_HERE:
        return {"ignored": "door events reach campus-ops directly"}
    data = alert.get("data", {})
    src = data.get("src_ip") or data.get("srcip")
    level = int(rule.get("level", 0))
    sid = (data.get("alert") or {}).get("signature_id", "")
    key = f"wazuh:{rule.get('id')}:{sid}:{src or data.get('mac') or data.get('port') or ''}"
    with db() as c:
        dup = c.execute("SELECT id FROM incidents WHERE dedupe_key=%s AND ts > now() - interval '10 minutes'",
                        (key,)).fetchone()
        if dup:
            c.execute("UPDATE incidents SET last_seen = now(), details = jsonb_set(details, '{repeats}', to_jsonb(coalesce((details->>'repeats')::int,0)+1)) WHERE id=%s",
                      (dup["id"],))
            return {"incident": dup["id"], "deduplicated": True}
        a = asset_for_ip(c, src)
        title = rule.get("description", "Wazuh alert")
        inc = c.execute("""INSERT INTO incidents (source, rule_id, level, title, src_ip, asset, zone, details, dedupe_key)
                           VALUES ('wazuh', %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id""",
                        (str(rule.get("id")), level, title, src, a["id"] if a else None, a["zone"] if a else None,
                         json.dumps({"agent": alert.get("agent", {}).get("name"), "data": data,
                                     "wazuh_ts": alert.get("timestamp")}), key)).fetchone()["id"]
        wo = None
        if level >= 10:
            wo = open_work_order(c, f"Investigate: {title}", "security", "P1", "wazuh", "wazuh",
                                 a["id"] if a else None, a["zone"] if a else None)
            c.execute("UPDATE incidents SET work_order=%s WHERE id=%s", (wo, inc))
        audit(c, "wazuh", "incident.open", f"incident:{inc}", {"rule": rule.get("id"), "level": level, "src_ip": src,
                                                               "asset": a["id"] if a else None, "wo": wo})
    return {"incident": inc, "work_order": wo}


@app.get("/api/incidents")
def incidents(p: Principal = Depends(principal), since_id: int = 0):
    p.need("incident.read")
    with db() as c:
        return c.execute("SELECT * FROM incidents WHERE id > %s ORDER BY id", (since_id,)).fetchall()


# ------------------------------------------------------------------ work orders
@app.get("/api/work-orders")
def list_wo(p: Principal = Depends(principal), status: str | None = None):
    if not any(rules.allowed(p.roles, x) for x in ("wo.read_all", "wo.read_assigned", "wo.read_open")):
        raise HTTPException(403, "no work order access")
    with db() as c:
        rows = c.execute("SELECT * FROM work_orders ORDER BY id").fetchall()
    return [r for r in rows if rules.visible(r, p.name, p.roles) and (not status or r["status"] == status)]


@app.post("/api/work-orders")
def create_wo(body: dict = Body(...), p: Principal = Depends(principal)):
    p.need("wo.create")
    if body.get("priority") not in ("P1", "P2", "P3", "P4"):
        raise HTTPException(422, "priority must be P1-P4")
    with db() as c:
        wo = open_work_order(c, body["title"], body.get("kind", "corrective"), body["priority"], "manual", p.name,
                             body.get("asset"), body.get("zone"))
    return {"id": wo}


@app.post("/api/work-orders/{wo_id}/{action}")
def wo_action(wo_id: int, action: str, body: dict = Body(default={}), p: Principal = Depends(principal)):
    with db() as c:
        wo = c.execute("SELECT * FROM work_orders WHERE id=%s FOR UPDATE", (wo_id,)).fetchone()
        if not wo:
            raise HTTPException(404, "no such work order")
        if action in ("start", "hold", "complete") and "contractor" in p.roles and wo["zone"]:
            person = c.execute("SELECT zones FROM people WHERE uid=%s", (p.name,)).fetchone()
            if wo["zone"] not in (person["zones"] if person else []):
                raise HTTPException(403, "contractor not cleared for this zone")
        note = body.get("note")
        try:
            target = rules.check_transition(wo, action, p.name, p.roles, note)
        except rules.TransitionError as e:
            audit(c, p.name, "wo.denied", f"wo:{wo_id}", {"action": action, "reason": str(e)})
            raise HTTPException(e.status, str(e))
        sets = {"status": target, "updated": now()}
        if action == "assign":
            who = body.get("to")
            if who not in MODEL["people"]:
                raise HTTPException(422, "unknown assignee")
            sets["assigned_to"] = who
        if action == "start" and not wo["started"]:
            sets["started"] = now()
        if action == "complete":
            sets.update(completed=now(), completed_by=p.name)
        if action == "verify":
            sets["verified_by"] = p.name
        if action == "close":
            sets["closed"] = now()
        notes = list(wo["notes"])
        if note:
            notes.append({"by": p.name, "at": now().isoformat(), "action": action, "note": note})
        sets["notes"] = json.dumps(notes)
        cols = ", ".join(f"{k}=%s" for k in sets)
        c.execute(f"UPDATE work_orders SET {cols} WHERE id=%s", (*sets.values(), wo_id))
        if action == "close" and wo["kind"] == "inspection":
            c.execute("UPDATE inspections SET work_order=NULL WHERE work_order=%s", (wo_id,))
        audit(c, p.name, f"wo.{action}", f"wo:{wo_id}", {"from": wo["status"], "to": target, "note": note,
                                                          "assigned_to": sets.get("assigned_to")})
    return {"id": wo_id, "status": target}


# ------------------------------------------------------------------ inspections
@app.get("/api/inspections")
def list_inspections(p: Principal = Depends(principal), due: bool = False):
    p.need("inspection.read")
    with db() as c:
        q = "SELECT i.*, a.zone FROM inspections i JOIN assets a ON a.id=i.asset"
        rows = c.execute(q + (" WHERE i.next_due <= now()" if due else "") + " ORDER BY next_due").fetchall()
    return rows


@app.post("/api/inspections/{ins_id}/complete")
def complete_inspection(ins_id: int, body: dict = Body(default={}), p: Principal = Depends(principal)):
    p.need("inspection.complete")
    result = body.get("result", "pass")
    with db() as c:
        ins = c.execute("SELECT i.*, a.zone FROM inspections i JOIN assets a ON a.id=i.asset WHERE i.id=%s FOR UPDATE",
                        (ins_id,)).fetchone()
        if not ins:
            raise HTTPException(404, "no such inspection")
        if "contractor" in p.roles:
            person = c.execute("SELECT zones FROM people WHERE uid=%s", (p.name,)).fetchone()
            if ins["zone"] not in person["zones"]:
                raise HTTPException(403, "contractor not cleared for this zone")
        t = now()
        c.execute("UPDATE inspections SET last_done=%s, next_due=%s, last_by=%s WHERE id=%s",
                  (t, t + timedelta(days=ins["every_days"]), p.name, ins_id))
        if ins["work_order"]:
            c.execute("""UPDATE work_orders SET status='completed', completed=now(), completed_by=%s, updated=now()
                         WHERE id=%s AND status NOT IN ('completed','verified','closed')""", (p.name, ins["work_order"]))
        if result == "fail":
            open_work_order(c, f"Inspection failed: {ins['name']} ({ins['asset']})", "corrective", "P2",
                            "inspection", p.name, ins["asset"])
        audit(c, p.name, "inspection.complete", f"inspection:{ins_id}", {"asset": ins["asset"], "rule": ins["rule_id"],
                                                                          "result": result})
    return {"id": ins_id, "next_due": (t + timedelta(days=ins["every_days"])).isoformat()}


# ------------------------------------------------------------------ people, access, assets
@app.post("/api/people/{uid}/suspend")
def suspend(uid: str, body: dict = Body(default={}), p: Principal = Depends(principal)):
    p.need("person.suspend")
    with db() as c:
        r = c.execute("UPDATE people SET status='disabled' WHERE uid=%s RETURNING badge", (uid,)).fetchone()
        if not r:
            raise HTTPException(404, "no such person")
        audit(c, p.name, "person.suspend", f"person:{uid}", {"reason": body.get("reason", "")})
    return {"uid": uid, "status": "disabled"}


@app.post("/api/people/{uid}/reinstate")
def reinstate(uid: str, p: Principal = Depends(principal)):
    p.need("person.suspend")
    with db() as c:
        c.execute("UPDATE people SET status='active' WHERE uid=%s", (uid,))
        audit(c, p.name, "person.reinstate", f"person:{uid}", {})
    return {"uid": uid, "status": "active"}


@app.get("/api/access-events")
def get_access(p: Principal = Depends(principal), since_id: int = 0):
    p.need("access.read")
    with db() as c:
        return c.execute("SELECT * FROM access_events WHERE id > %s ORDER BY id", (since_id,)).fetchall()


@app.get("/api/assets")
def assets(p: Principal = Depends(principal)):
    p.need("asset.read")
    with db() as c:
        return c.execute("SELECT * FROM assets ORDER BY id").fetchall()


@app.get("/api/alarms")
def alarms(p: Principal = Depends(principal), open_only: bool = True):
    p.need("alarm.read")
    with db() as c:
        return c.execute("SELECT * FROM alarms" + (" WHERE cleared IS NULL" if open_only else "") + " ORDER BY id").fetchall()


# ------------------------------------------------------------------ audit, reports, backups
@app.get("/api/audit/verify")
def audit_verify(p: Principal = Depends(principal)):
    p.need("report.read")
    with db() as c:
        return verify_audit(c)


@app.get("/api/reports/lifecycle")
def lifecycle(p: Principal = Depends(principal)):
    p.need("report.read")
    with db() as c:
        wo = c.execute("SELECT status, priority, count(*) n FROM work_orders GROUP BY 1,2 ORDER BY 1,2").fetchall()
        mttr = c.execute("""SELECT priority, round(avg(extract(epoch FROM completed-created))::numeric, 1) s, count(*) n
                            FROM work_orders WHERE completed IS NOT NULL GROUP BY 1 ORDER BY 1""").fetchall()
        ins = c.execute("SELECT count(*) total, count(*) FILTER (WHERE next_due > now()) in_date FROM inspections").fetchone()
        acc = c.execute("SELECT result, count(*) n FROM access_events GROUP BY 1").fetchall()
        al = c.execute("SELECT kind, count(*) FILTER (WHERE cleared IS NULL) open, count(*) total FROM alarms GROUP BY 1").fetchall()
    return {"work_orders": wo, "mttr_s": mttr, "inspections": ins, "access": acc, "alarms": al}


def run_backup() -> str:
    name = time.strftime("campus_ops-%Y%m%dT%H%M%SZ.dump", time.gmtime())
    dump = subprocess.run(["pg_dump", "-Fc", "--no-owner", os.environ["CAMPUS_OPS_DSN"]], capture_output=True,
                          check=True, timeout=120).stdout
    ctx = ssl.create_default_context(cafile=CA)
    req = urllib.request.Request(f"{BACKUP_URL}/backups/{name}", data=dump, method="PUT",
                                 headers={"Authorization": f"Bearer {token_for('backup')}",
                                          "X-SHA256": hashlib.sha256(dump).hexdigest()})
    urllib.request.urlopen(req, context=ctx, timeout=30).read()
    STATE.update(last_backup=time.time(), last_backup_name=name, backup_error=None)
    with db() as c:
        audit(c, "system", "backup", name, {"bytes": len(dump), "sha256": hashlib.sha256(dump).hexdigest(),
                                            "store": BACKUP_URL})
    return name


@app.post("/api/backups/run")
def backup_now(p: Principal = Depends(principal)):
    p.need("backup.run")
    return {"backup": run_backup()}


@app.get("/api/backups/status")
def backup_status(p: Principal = Depends(principal)):
    p.need("backup.read")
    return {"last": STATE["last_backup_name"], "age_s": time.time() - STATE["last_backup"] if STATE["last_backup"] else None,
            "error": STATE["backup_error"]}


# ------------------------------------------------------------------ background jobs
def sweep():
    """Offline devices, utilities, overdue inspections. Every 5 s."""
    with db() as c:
        stale = c.execute("""SELECT id FROM assets WHERE networked AND type NOT IN ('switch','core-firewall')
                             AND last_seen IS NOT NULL AND last_seen < now() - %s * interval '1 second'
                             AND NOT EXISTS (SELECT 1 FROM alarms al WHERE al.asset = assets.id AND al.kind = 'offline'
                                             AND al.cleared IS NULL)""",
                          (OFFLINE_AFTER,)).fetchall()
        for a in stale:
            c.execute("UPDATE assets SET status='offline' WHERE id=%s", (a["id"],))
            open_alarm(c, a["id"], "offline", None, None, f"no report for {OFFLINE_AFTER}s", "warning",
                       f"Device offline: {a['id']}", "P2", "system")
        # utilities: mains lost on the plant meter -> the generator must pick up
        last = {r["metric"]: r for r in c.execute(
            """SELECT DISTINCT ON (metric) metric, value, ts FROM readings
               WHERE metric IN ('feeder_load_pct','generator_state') AND ts > now() - interval '60 seconds'
               ORDER BY metric, ts DESC""").fetchall()}
        feeder = last.get("feeder_load_pct", {}).get("value")
        gen = last.get("generator_state", {}).get("value")
        if feeder is not None and feeder <= 0:
            STATE["mains_lost_since"] = STATE["mains_lost_since"] or time.time()
        elif feeder is not None:
            if STATE["mains_lost_since"]:
                audit(c, "system", "utilities.mains_restored", "zone:B3-PLANT", {})
            STATE["mains_lost_since"] = None
        if STATE["mains_lost_since"]:
            st = rules.utility_state(feeder, gen, time.time() - STATE["mains_lost_since"])
            meter = next(k for k, v in MODEL["assets"].items() if v["type"] == "power-meter")
            genid = next(k for k, v in MODEL["assets"].items() if v["type"] == "generator")
            open_alarm(c, meter, "mains_lost", None, 0, "feeder at 0%", "warning", "Mains power lost: B3 utilities plant",
                       "P2", "system")
            if st == "on_generator":
                clear_alarm(c, genid, "generator_failed", None, "system")
            if st == "generator_failed":
                open_alarm(c, genid, "generator_failed", None, gen or 0, "not running 20s after mains loss", "critical",
                           "Generator failed to start after mains loss", "P1", "system")
        else:
            for k, v in MODEL["assets"].items():
                if v["type"] == "power-meter":
                    clear_alarm(c, k, "mains_lost", None, "system")
                if v["type"] == "generator":
                    clear_alarm(c, k, "generator_failed", None, "system")
        # overdue inspections -> one work order each
        for ins in c.execute("""SELECT i.id, i.name, i.asset FROM inspections i
                                WHERE i.next_due <= now() AND i.work_order IS NULL""").fetchall():
            wo = open_work_order(c, f"Inspection due: {ins['name']} ({ins['asset']})", "inspection", "P3", "schedule",
                                 "system", ins["asset"])
            c.execute("UPDATE inspections SET work_order=%s WHERE id=%s", (wo, ins["id"]))


def worker():
    last_backup_try = 0.0
    while True:
        time.sleep(5)
        try:
            sweep()
        except Exception as e:
            print("sweep failed:", repr(e), flush=True)
        if time.time() - last_backup_try >= BACKUP_EVERY:
            last_backup_try = time.time()
            try:
                run_backup()
            except Exception as e:
                STATE["backup_error"] = repr(e)[:300]
                print("backup failed:", repr(e), flush=True)


@app.on_event("startup")
def startup():
    _load_tokens()
    for attempt in range(60):
        try:
            seed()
            break
        except Exception as e:
            print("waiting for database:", repr(e), flush=True)
            time.sleep(2)
    threading.Thread(target=worker, daemon=True).start()


# ------------------------------------------------------------------ dashboard
@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request, token: str | None = Query(default=None)):
    p = _tokens.get(token or request.cookies.get("kp_token", ""))
    if not p or not rules.allowed(p.roles, "dashboard"):
        raise HTTPException(401, "dashboard needs a viewer token: /dashboard?token=...")
    with db() as c:
        zones = c.execute("""SELECT z.*, count(a.id) FILTER (WHERE a.status='alarm') alarm,
                             count(a.id) FILTER (WHERE a.status='offline') offline, count(a.id) assets
                             FROM zones z LEFT JOIN assets a ON a.zone=z.id GROUP BY z.id ORDER BY z.id""").fetchall()
        wos = c.execute("""SELECT id, priority, status, title, assigned_to FROM work_orders
                           WHERE status NOT IN ('closed') ORDER BY priority, id DESC LIMIT 14""").fetchall()
        incs = c.execute("SELECT id, ts, level, title, src_ip, asset FROM incidents ORDER BY id DESC LIMIT 8").fetchall()
        acc = c.execute("SELECT ts, zone, uid, badge, result, reason FROM access_events ORDER BY id DESC LIMIT 8").fetchall()
        due = c.execute("SELECT count(*) n FROM inspections WHERE next_due <= now()").fetchone()["n"]
        total_ins = c.execute("SELECT count(*) n FROM inspections").fetchone()["n"]
        chain = verify_audit(c)
    e = html.escape
    buildings = {}
    for z in zones:
        buildings.setdefault(z["building"], []).append(z)

    def zone_card(z):
        st = "alarm" if z["alarm"] else ("offline" if z["offline"] else "ok")
        label = {"alarm": f"{z['alarm']} alarm", "offline": f"{z['offline']} offline", "ok": "normal"}[st]
        return (f'<div class="zone {st}"><b>{e(z["name"])}</b><span>{e(z["id"])} · {e(z["profile"])}'
                f'{" · two-person" if z["two_person"] else ""}</span><em>{label} · {z["assets"]} assets</em></div>')

    bl = "".join(f'<section><h3>{e(b)} · {e(MODEL["buildings"][b]["name"])}</h3>'
                 f'<div class="zones">{"".join(zone_card(z) for z in zs)}</div></section>'
                 for b, zs in sorted(buildings.items()))
    rows = lambda items, cols: "".join("<tr>" + "".join(f"<td>{e(str(r[c] if r[c] is not None else ''))}</td>" for c in cols) + "</tr>" for r in items)
    ts = lambda r: r["ts"].astimezone(timezone.utc).strftime("%H:%M:%S")
    for r in incs + acc:
        r["ts"] = ts(r)
    page = f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Kestrel Point campus-ops</title><style>
:root{{--bg:#0f1418;--panel:#182027;--ink:#e6edf3;--mute:#8b98a5;--ok:#3fb950;--warn:#d29922;--bad:#f85149;--line:#2a343d}}
body{{margin:0;background:var(--bg);color:var(--ink);font:14px/1.4 system-ui,sans-serif}} header{{padding:16px 20px;border-bottom:1px solid var(--line);display:flex;gap:20px;align-items:baseline;flex-wrap:wrap}}
h1{{font-size:18px;margin:0}} h2{{font-size:14px;color:var(--mute);margin:0 0 8px;text-transform:uppercase;letter-spacing:.06em}} h3{{font-size:13px;margin:0 0 8px}}
main{{display:grid;grid-template-columns:1.25fr 1fr;gap:16px;padding:16px 20px}} .panel{{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 14px}}
.zones{{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:8px;margin-bottom:12px}} .zone{{border-left:4px solid var(--ok);background:#1e2830;padding:8px;border-radius:4px;display:flex;flex-direction:column;gap:2px}}
.zone span,.zone em{{color:var(--mute);font-size:12px;font-style:normal}} .zone.alarm{{border-color:var(--bad)}} .zone.offline{{border-color:var(--warn)}}
table{{width:100%;border-collapse:collapse;font-size:12.5px}} td{{padding:4px 6px;border-top:1px solid var(--line);vertical-align:top}}
.kpi{{color:var(--mute)}} .kpi b{{color:var(--ink);font-size:16px}} @media(max-width:900px){{main{{grid-template-columns:1fr}}}}
</style></head><body><header><h1>Kestrel Point · campus operations</h1>
<span class="kpi"><b>{len(wos)}</b> open work orders</span><span class="kpi"><b>{due}</b>/{total_ins} inspections due</span>
<span class="kpi">audit chain <b>{'intact' if chain['ok'] else 'BROKEN'}</b> ({chain['entries']} entries)</span>
<span class="kpi">last backup <b>{e(STATE['last_backup_name'] or 'none yet')}</b></span></header>
<main><div class="panel"><h2>Buildings and zones</h2>{bl}</div>
<div style="display:flex;flex-direction:column;gap:16px">
<div class="panel"><h2>Work orders</h2><table>{rows(wos, ['id','priority','status','title','assigned_to'])}</table></div>
<div class="panel"><h2>Security incidents</h2><table>{rows(incs, ['ts','level','title','asset'])}</table></div>
<div class="panel"><h2>Door events</h2><table>{rows(acc, ['ts','zone','uid','result','reason'])}</table></div>
</div></main></body></html>"""
    resp = HTMLResponse(page)
    if token:
        resp.set_cookie("kp_token", token, httponly=True, secure=True, samesite="strict")
    return resp
