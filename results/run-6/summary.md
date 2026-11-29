# Rehearsal run 6

Started 2026-11-28 18:41, took 2.8 minutes.

| Scenario | Passed | Checks |
| --- | --- | --- |
| ids | 11 | 13 |
| physical | 16 | 16 |

**27 of 29 checks passed.**

## ids

- PASS: door controller scanning 10.60.100.10: Suricata alert reaches Wazuh as rule 100140 (level 10)
- PASS: active response puts the door controller in quarantine on both cores
- PASS: campus-ops opens an incident naming the asset (KP-B1-DOOR-01) with a P1 work order
- PASS: while quarantined the controller cannot reach campus-ops
- PASS: quarantined controller still decides at the door from its cache (a.moreau granted B1-ADMIN)
- PASS: and queues the event for later
- FAIL: released: the queued events are delivered (null)
- PASS: lab-1 resolving c2.badactor.test: Suricata 9100004 -> Wazuh 100140
- PASS: lab-1 is quarantined at the core
- FAIL: incident opened for lab-1 (null)
- PASS: 6 wrong passwords for s.nguyen: Wazuh correlates them (RADIUS 100162 and/or NAC 100103, level 10)
- PASS: the guessing port never left quarantine
- PASS: password guessing becomes a campus-ops incident

```json
{
 "scan_to_suricata_alert_s": 0.2,
 "scan_to_wazuh_alert_s": 0.62,
 "first_signature": "KP device VLAN host opened an admin or database port",
 "scan_to_quarantine_s": 18000.16,
 "scan_to_incident_s": 2.18,
 "queue_drain_after_release_s": 30,
 "dns_c2_to_wazuh_s": 0.59,
 "guessing_rules": [
  "100103"
 ],
 "duration_s": 109.4
}
```

## physical

- PASS: door: security officer into the operations floor -> granted (authorized)
- PASS: door: facility manager has no OPS clearance -> denied (not_authorized)
- PASS: door: unknown badge -> denied (unknown_badge)
- PASS: door: former employee's badge -> denied (badge_disabled)
- PASS: door: clinic staff into the clinic -> granted (authorized)
- PASS: door: clinic staff not cleared for the lab -> denied (not_authorized)
- PASS: two-person secure room: first badge waits, same badge again denied, second person opens it
- PASS: contractor badge opens the utilities plant at 10:00 but not at 22:00
- PASS: forced magazine door and held QRA door both become incidents with work orders
- PASS: one badge denied 3 times in 2 minutes: Wazuh rule 100124 (level 10)
- PASS: security officer suspends m.lavoie: the B3 door refuses the badge after its next sync
- PASS: a viewer may not suspend anyone (403)
- PASS: campus-ops stopped: 20 badge swipes still decided at the door (all granted)
- PASS: all 20 events are queued at the controller
- PASS: campus-ops back: the queue drains
- PASS: every queued event arrived exactly once (no loss, no duplicates)

```json
{
 "door_event_to_incident_s": 1.29,
 "suspension_to_door_s": 8.61,
 "outage_queue_drain_s": 0.65,
 "duration_s": 57.5
}
```
