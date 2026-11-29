"""campus-ops decision logic."""
from datetime import datetime, timedelta, timezone

import pytest

from campus_ops import rules

T = datetime(2026, 11, 27, 10, 0, tzinfo=timezone(timedelta(hours=-5)))
OFFICER = {"uid": "j", "badge": "1", "status": "active", "zones": ["B2-SECURE", "B2-OPS"], "hours": None}
OTHER = {**OFFICER, "uid": "k", "badge": "2"}


def test_door_basic_decisions():
    assert rules.decide(None, "B2-OPS", {}, T, None)[:2] == ("denied", "unknown_badge")
    assert rules.decide({**OFFICER, "status": "disabled"}, "B2-OPS", {}, T, None)[1] == "badge_disabled"
    assert rules.decide(OFFICER, "B3-LAB", {}, T, None)[1] == "not_authorized"
    assert rules.decide(OFFICER, "B2-OPS", {}, T, None)[0] == "granted"


def test_contractor_hours():
    c = {**OFFICER, "zones": ["B3-PLANT"], "hours": "07:00-17:00"}
    assert rules.decide(c, "B3-PLANT", {}, T, None)[0] == "granted"
    assert rules.decide(c, "B3-PLANT", {}, T.replace(hour=22), None)[1] == "outside_hours"


def test_two_person_rule():
    zone = {"two_person": True}
    r1, why1, pend = rules.decide(OFFICER, "B2-SECURE", zone, T, None)
    assert (r1, why1) == ("pending", "waiting_second_person")
    assert rules.decide(OFFICER, "B2-SECURE", zone, T + timedelta(seconds=5), pend)[1] == "two_person_same_badge"
    assert rules.decide(OTHER, "B2-SECURE", zone, T + timedelta(seconds=10), pend)[0] == "granted"
    # too late: the second person starts a new wait
    assert rules.decide(OTHER, "B2-SECURE", zone, T + timedelta(seconds=40), pend)[0] == "pending"


@pytest.mark.parametrize("action,status,actor,roles,note,expect", [
    ("start", "assigned", "tech", ["technician"], None, "in_progress"),
    ("complete", "in_progress", "tech", ["technician"], "done", "completed"),
    ("verify", "completed", "boss", ["facility_manager"], None, "verified"),
    ("close", "verified", "boss", ["facility_manager"], None, "closed"),
])
def test_work_order_happy_path(action, status, actor, roles, note, expect):
    wo = {"status": status, "assigned_to": "tech", "completed_by": "tech"}
    assert rules.check_transition(wo, action, actor, roles, note) == expect


@pytest.mark.parametrize("action,status,actor,roles,note,code", [
    ("start", "assigned", "other", ["technician"], None, 403),      # not the assignee
    ("complete", "in_progress", "tech", ["technician"], "", 409),   # no note
    ("verify", "completed", "tech", ["facility_manager"], None, 403),  # own work
    ("verify", "completed", "tech", ["technician"], None, 403),     # role
    ("close", "open", "boss", ["facility_manager"], None, 409),     # skipping steps
    ("assign", "open", "x", ["viewer"], None, 403),
])
def test_work_order_refusals(action, status, actor, roles, note, code):
    wo = {"status": status, "assigned_to": "tech", "completed_by": "tech"}
    with pytest.raises(rules.TransitionError) as e:
        rules.check_transition(wo, action, actor, roles, note)
    assert e.value.status == code


def test_contractor_only_sees_own_orders():
    wo = {"status": "open", "assigned_to": "someone"}
    assert not rules.visible(wo, "t.contract", ["contractor"])
    assert rules.visible({**wo, "assigned_to": "t.contract"}, "t.contract", ["contractor"])
    assert rules.visible(wo, "m", ["technician"])          # technicians see the open queue


def test_profile_limits():
    health = {"environment": {"fridge_c": {"min": 2, "max": 8, "critical": True}}}
    assert rules.evaluate(health, "fridge_c", 5) is None
    b = rules.evaluate(health, "fridge_c", 9.4)
    assert b.limit == "above 8" and b.critical
    assert rules.priority_for(b, "normal") == "P1"
    assert rules.evaluate(health, "humidity_pct", 99) is None   # not a limit of this profile


def test_utilities_escalation():
    assert rules.utility_state(45, 0, 30) is None
    assert rules.utility_state(0, 0, 5) == "mains_lost"
    assert rules.utility_state(0, 0, 25) == "generator_failed"
    assert rules.utility_state(0, 1, 25) == "on_generator"


def test_inspections_come_from_the_zone_profile():
    zones = {"Z": {"profile": "lab"}}
    profiles = {"lab": {"inspections": [{"id": "eyewash", "name": "Eyewash", "every_days": 7, "asset_type": "eyewash"}]}}
    out = rules.inspections_for([{"id": "A", "type": "eyewash", "zone": "Z"}, {"id": "B", "type": "door", "zone": "Z"}],
                                zones, profiles)
    assert [i["asset"] for i in out] == ["A"]
