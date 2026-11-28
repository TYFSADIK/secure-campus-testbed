"""Pure decision logic shared by campus-ops, the door controllers and the unit tests.

Nothing here touches the database or the network.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, time as dtime, timedelta

# ------------------------------------------------------------------ roles
PERMISSIONS = {
    "facility_manager": {"wo.read_all", "wo.create", "wo.assign", "wo.verify", "wo.close", "wo.work",
                         "asset.read", "asset.write", "inspection.read", "inspection.complete",
                         "alarm.read", "access.read", "report.read", "backup.read", "dashboard"},
    "technician":       {"wo.read_assigned", "wo.read_open", "wo.work", "wo.create", "asset.read",
                         "inspection.read", "inspection.complete", "alarm.read", "dashboard"},
    "security_officer": {"wo.read_all", "wo.create", "wo.assign", "wo.work", "incident.read", "incident.write",
                         "access.read", "person.suspend", "asset.read", "alarm.read", "report.read", "dashboard"},
    "netadmin":         {"asset.read", "incident.read", "backup.read", "backup.run", "report.read", "dashboard"},
    "viewer":           {"dashboard", "asset.read"},
    "contractor":       {"wo.read_assigned", "wo.work", "inspection.read", "inspection.complete"},
    "device":           {"device.report", "door.sync", "door.events"},
    "siem":             {"incident.ingest"},
}


def allowed(roles: list[str], perm: str) -> bool:
    return any(perm in PERMISSIONS.get(r, ()) for r in roles)


# ------------------------------------------------------------------ work orders
TRANSITIONS = {
    # action: (from states, to state, permission)
    "assign":   ({"open", "assigned", "on_hold"}, "assigned", "wo.assign"),
    "start":    ({"assigned", "on_hold"}, "in_progress", "wo.work"),
    "hold":     ({"in_progress"}, "on_hold", "wo.work"),
    "complete": ({"in_progress"}, "completed", "wo.work"),
    "verify":   ({"completed"}, "verified", "wo.verify"),
    "reopen":   ({"completed"}, "in_progress", "wo.verify"),
    "close":    ({"verified"}, "closed", "wo.close"),
}


class TransitionError(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status = status


def check_transition(wo: dict, action: str, actor: str, roles: list[str], note: str | None) -> str:
    """Return the new status or raise TransitionError(403 or 409)."""
    if action not in TRANSITIONS:
        raise TransitionError(400, f"unknown action {action}")
    sources, target, perm = TRANSITIONS[action]
    if not allowed(roles, perm):
        raise TransitionError(403, f"role may not {action}")
    if action in ("start", "hold", "complete") and wo.get("assigned_to") != actor:
        raise TransitionError(403, "only the assignee works the order")
    if action == "verify" and wo.get("completed_by") == actor:
        raise TransitionError(403, "separation of duties: the person who completed it cannot verify it")
    if action == "complete" and not (note and note.strip()):
        raise TransitionError(409, "completion needs a note")
    if wo["status"] not in sources:
        raise TransitionError(409, f"cannot {action} from {wo['status']}")
    return target


def visible(wo: dict, actor: str, roles: list[str]) -> bool:
    if allowed(roles, "wo.read_all"):
        return True
    if allowed(roles, "wo.read_assigned") and wo.get("assigned_to") == actor:
        return True
    if allowed(roles, "wo.read_open") and wo["status"] == "open":
        return True
    return False


# ------------------------------------------------------------------ environment
@dataclass
class Breach:
    metric: str
    value: float
    limit: str
    critical: bool


def evaluate(profile: dict, metric: str, value: float) -> Breach | None:
    """Check one reading against the zone profile's environmental limits."""
    lim = (profile.get("environment") or {}).get(metric)
    if not lim:
        return None
    lo, hi = lim.get("min"), lim.get("max")
    if lo is not None and value < lo:
        return Breach(metric, value, f"below {lo}", bool(lim.get("critical")))
    if hi is not None and value > hi:
        return Breach(metric, value, f"above {hi}", bool(lim.get("critical")))
    return None


def priority_for(breach: Breach, criticality: str) -> str:
    if breach.critical or criticality == "high":
        return "P1"
    return "P2"


# ------------------------------------------------------------------ inspections
def next_due(last_done: datetime | None, every_days: int, seeded_at: datetime) -> datetime:
    base = last_done or seeded_at
    return base + timedelta(days=every_days)


def inspections_for(assets: list[dict], zones: dict, profiles: dict) -> list[dict]:
    """Inspection rules that apply to each asset, from its zone's profile."""
    out = []
    for a in assets:
        prof = profiles[zones[a["zone"]]["profile"]]
        for rule in prof.get("inspections", []):
            if rule["asset_type"] == a["type"]:
                out.append({"asset": a["id"], "rule_id": rule["id"], "name": rule["name"],
                            "every_days": rule["every_days"]})
    return out


# ------------------------------------------------------------------ doors
TWO_PERSON_WINDOW_S = 30


def in_hours(hours: str | None, now: datetime) -> bool:
    if not hours:
        return True
    a, b = hours.split("-")
    start = dtime.fromisoformat(a)
    end = dtime.fromisoformat(b)
    return start <= now.time() <= end


def decide(person: dict | None, zone: str, zone_rule: dict, now: datetime,
           pending: dict | None) -> tuple[str, str, dict | None]:
    """Door decision. Returns (result, reason, new_pending).

    result: granted | denied | pending. A two-person zone opens only when two
    different authorised badges are presented within 30 seconds."""
    if person is None:
        return "denied", "unknown_badge", pending
    if person.get("status") != "active":
        return "denied", "badge_disabled", pending
    if zone not in person.get("zones", []):
        return "denied", "not_authorized", pending
    if not in_hours(person.get("hours"), now):
        return "denied", "outside_hours", pending
    if zone_rule.get("two_person"):
        if pending and (now - pending["at"]).total_seconds() <= TWO_PERSON_WINDOW_S:
            if pending["badge"] == person["badge"]:
                return "denied", "two_person_same_badge", pending
            return "granted", "two_person", None
        return "pending", "waiting_second_person", {"badge": person["badge"], "at": now}
    return "granted", "authorized", pending


# ------------------------------------------------------------------ utilities outage
def utility_state(feeder_load_pct: float | None, generator_state: float | None, since_s: float) -> str | None:
    """Mains lost and the generator has not picked up after 20 s: escalate."""
    if feeder_load_pct is None or feeder_load_pct > 0:
        return None
    if generator_state and generator_state >= 1:
        return "on_generator"
    return "generator_failed" if since_s >= 20 else "mains_lost"
