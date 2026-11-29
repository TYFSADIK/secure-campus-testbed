# Rehearsal run 16

Started 2026-11-28 20:03, took 6.0 minutes.

| Scenario | Passed | Checks |
| --- | --- | --- |
| physical | 16 | 16 |
| recovery | 14 | 15 |

**30 of 31 checks passed.**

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
 "door_event_to_incident_s": 1.22,
 "suspension_to_door_s": 6.49,
 "outage_queue_drain_s": 0.06,
 "duration_s": 55.0
}
```

## recovery

- PASS: baseline: every probe healthy before the failures
- FAIL: core-a powered off: core-b takes every gateway (VRRP) and STP reroutes all three buildings (null)
- PASS: core-b holds the gateway addresses
- PASS: core-a back: it takes the gateways back (preempt)
- PASS: sw-b3 uplink to core-a cut: B3 traffic moves to the core-b uplink
- PASS: with the ruleset flushed a guest can reach a staff workstation (the test sees the breach)
- PASS: drift check on core-a reports the live firewall differs from the rendered one
- PASS: Ansible restores the ruleset; the guest is blocked again
- PASS: drift check is clean again
- PASS: backup to the B2 store
- PASS: tables dropped: campus-ops cannot serve work orders
- PASS: restored from the newest backup: row counts match the backup
- PASS: the order written after the backup is gone (that is the recovery point)
- PASS: audit chain verifies after the restore
- PASS: RADIUS rejects logged while the SIEM was down arrive after it restarts (agent buffer)

```json
{
 "core_a_loss": {
  "staff-https": {
   "longest_outage_s": 8.8,
   "probes": 595,
   "availability": 98.15
  },
  "clinic-https": {
   "longest_outage_s": 8.8,
   "probes": 595,
   "availability": 98.15
  },
  "ops-dns": {
   "longest_outage_s": 8.1,
   "probes": 598,
   "availability": 98.33
  },
  "lab-internet": {
   "longest_outage_s": 8.8,
   "probes": 595,
   "availability": 98.15
  },
  "door-b3-https": {
   "longest_outage_s": 8.8,
   "probes": 595,
   "availability": 98.15
  },
  "vpn-staff-https": {
   "longest_outage_s": 125.2,
   "probes": 157,
   "availability": 0.0
  }
 },
 "core_a_return": {
  "staff-https": {
   "longest_outage_s": 6.4,
   "probes": 87,
   "availability": 90.8
  },
  "clinic-https": {
   "longest_outage_s": 6.4,
   "probes": 87,
   "availability": 90.8
  },
  "ops-dns": {
   "longest_outage_s": 6.4,
   "probes": 87,
   "availability": 90.8
  },
  "lab-internet": {
   "longest_outage_s": 6.4,
   "probes": 87,
   "availability": 90.8
  },
  "door-b3-https": {
   "longest_outage_s": 6.4,
   "probes": 87,
   "availability": 90.8
  },
  "vpn-staff-https": {
   "longest_outage_s": 11.3,
   "probes": 67,
   "availability": 79.1
  }
 },
 "b3_uplink_cut": {
  "clinic-https": {
   "longest_outage_s": 8.0,
   "probes": 19,
   "availability": 47.37
  },
  "lab-internet": {
   "longest_outage_s": 8.0,
   "probes": 19,
   "availability": 47.37
  },
  "door-b3-https": {
   "longest_outage_s": 8.0,
   "probes": 19,
   "availability": 47.37
  }
 },
 "b3_uplink_restored": {
  "clinic-https": {
   "longest_outage_s": 8.0,
   "probes": 47,
   "availability": 78.72
  },
  "lab-internet": {
   "longest_outage_s": 8.0,
   "probes": 47,
   "availability": 78.72
  },
  "door-b3-https": {
   "longest_outage_s": 8.0,
   "probes": 47,
   "availability": 78.72
  }
 },
 "firewall_restore_by_ansible_s": 27.9,
 "db_restore": {
  "restore_script_ms": 3843,
  "rto_s": 4.1,
  "backup": "campus_ops-20261129T010759Z.dump"
 },
 "siem_outage": {
  "buffered_alerts_delivered": 2,
  "delivery_after_restart_s": 0.1
 },
 "duration_s": 303.1
}
```

Note: Switch and door syslog is UDP: events sent while the manager is down are lost. campus-ops still has every door event; the NAC agent keeps its own JSON log on the switch.
