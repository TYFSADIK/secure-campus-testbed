# Rehearsal run 8

Started 2026-11-28 18:47, took 3.0 minutes.

| Scenario | Passed | Checks |
| --- | --- | --- |
| ids | 10 | 13 |

**10 of 13 checks passed.**

## ids

- PASS: door controller scanning 10.60.100.10: Suricata alert reaches Wazuh as rule 100140 (level 10)
- PASS: active response puts the door controller in quarantine on both cores
- FAIL: campus-ops opens an incident naming the asset (KP-B1-DOOR-01) with a P1 work order (null)
- PASS: while quarantined the controller cannot reach campus-ops
- PASS: quarantined controller still decides at the door from its cache (a.moreau granted B1-ADMIN)
- PASS: and queues the event for later
- PASS: released: the queued events are delivered
- PASS: lab-1 resolving c2.badactor.test: Suricata 9100004 -> Wazuh 100140
- PASS: lab-1 is quarantined at the core
- FAIL: incident opened for lab-1 (null)
- PASS: 6 wrong passwords for s.nguyen: Wazuh correlates them (RADIUS 100162 and/or NAC 100103, level 10)
- PASS: the guessing port never left quarantine
- FAIL: password guessing becomes a campus-ops incident (null)

```json
{
 "scan_to_suricata_alert_s": 0.06,
 "scan_to_wazuh_alert_s": 0.47,
 "first_signature": "KP device VLAN host opened an admin or database port",
 "scan_to_quarantine_s": 0.51,
 "queue_drain_after_release_s": 1.16,
 "dns_c2_to_wazuh_s": 0.3,
 "guessing_rules": [
  "100103"
 ],
 "duration_s": 180.1
}
```
