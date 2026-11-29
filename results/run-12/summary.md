# Rehearsal run 12

Started 2026-11-28 18:56, took 9.9 minutes.

| Scenario | Passed | Checks |
| --- | --- | --- |
| recovery | 11 | 15 |

**11 of 15 checks passed.**

## recovery

- FAIL: baseline: every probe healthy before the failures (null)
- FAIL: core-a powered off: core-b takes every gateway (VRRP) and STP reroutes all three buildings (null)
- PASS: core-b holds the gateway addresses
- PASS: core-a back: it takes the gateways back (preempt)
- FAIL: sw-b3 uplink to core-a cut: B3 traffic moves to the core-b uplink (null)
- PASS: with the ruleset flushed a guest can reach a staff workstation (the test sees the breach)
- PASS: drift check on core-a reports the live firewall differs from the rendered one
- PASS: Ansible restores the ruleset; the guest is blocked again
- PASS: drift check is clean again
- PASS: backup to the B2 store
- PASS: tables dropped: campus-ops cannot serve work orders
- FAIL: restored from the newest backup: row counts match the backup ({"before": {"work_orders": "66", "access_events": "62", "audit": "210", "incidents": "39"}, "after": {"work_orders": "66", "access_events": "62", "audit": "209", "incidents": "39"}})
- PASS: the order written after the backup is gone (that is the recovery point)
- PASS: audit chain verifies after the restore
- PASS: RADIUS rejects logged while the SIEM was down arrive after it restarts (agent buffer)

```json
{
 "core_a_loss": {
  "staff-https": {
   "longest_outage_s": 37.7,
   "probes": 484,
   "availability": 90.29
  },
  "clinic-https": {
   "longest_outage_s": 37.7,
   "probes": 484,
   "availability": 90.29
  },
  "ops-dns": {
   "longest_outage_s": 28.9,
   "probes": 517,
   "availability": 93.04
  },
  "lab-internet": {
   "longest_outage_s": 28.9,
   "probes": 516,
   "availability": 93.02
  },
  "door-b3-https": {
   "longest_outage_s": 124.5,
   "probes": 156,
   "availability": 0.0
  },
  "vpn-staff-https": {
   "longest_outage_s": 0.0,
   "probes": 0,
   "availability": null
  }
 },
 "core_a_return": {
  "staff-https": {
   "longest_outage_s": 9.6,
   "probes": 525,
   "availability": 97.71
  },
  "clinic-https": {
   "longest_outage_s": 9.6,
   "probes": 525,
   "availability": 97.71
  },
  "ops-dns": {
   "longest_outage_s": 7.2,
   "probes": 534,
   "availability": 98.31
  },
  "lab-internet": {
   "longest_outage_s": 99.9,
   "probes": 158,
   "availability": 13.92
  },
  "door-b3-https": {
   "longest_outage_s": 110.8,
   "probes": 139,
   "availability": 0.0
  },
  "vpn-staff-https": {
   "longest_outage_s": 0.0,
   "probes": 0,
   "availability": null
  }
 },
 "b3_uplink_cut": {
  "clinic-https": {
   "longest_outage_s": 8.0,
   "probes": 423,
   "availability": 97.64
  },
  "lab-internet": {
   "longest_outage_s": 90.3,
   "probes": 115,
   "availability": 0.0
  },
  "door-b3-https": {
   "longest_outage_s": 90.0,
   "probes": 113,
   "availability": 0.0
  }
 },
 "b3_uplink_restored": {
  "clinic-https": {
   "longest_outage_s": 8.0,
   "probes": 345,
   "availability": 97.1
  },
  "lab-internet": {
   "longest_outage_s": 73.9,
   "probes": 94,
   "availability": 0.0
  },
  "door-b3-https": {
   "longest_outage_s": 74.7,
   "probes": 94,
   "availability": 0.0
  }
 },
 "firewall_restore_by_ansible_s": 27.6,
 "db_restore": {
  "restore_script_ms": 3898,
  "rto_s": 4.2,
  "backup": "campus_ops-20261129T000504Z.dump"
 },
 "siem_outage": {
  "buffered_alerts_delivered": 2,
  "delivery_after_restart_s": 0.1
 },
 "duration_s": 594.0
}
```

Note: Switch and door syslog is UDP: events sent while the manager is down are lost. campus-ops still has every door event; the NAC agent keeps its own JSON log on the switch.
