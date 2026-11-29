# Rehearsal run 13

Started 2026-11-28 19:08, took 8.9 minutes.

| Scenario | Passed | Checks |
| --- | --- | --- |
| recovery | 13 | 15 |

**13 of 15 checks passed.**

## recovery

- PASS: baseline: every probe healthy before the failures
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
- PASS: restored from the newest backup: row counts match the backup
- PASS: the order written after the backup is gone (that is the recovery point)
- PASS: audit chain verifies after the restore
- PASS: RADIUS rejects logged while the SIEM was down arrive after it restarts (agent buffer)

```json
{
 "core_a_loss": {
  "staff-https": {
   "longest_outage_s": 8.8,
   "probes": 594,
   "availability": 98.15
  },
  "clinic-https": {
   "longest_outage_s": 8.8,
   "probes": 595,
   "availability": 98.15
  },
  "ops-dns": {
   "longest_outage_s": 8.8,
   "probes": 594,
   "availability": 98.15
  },
  "lab-internet": {
   "longest_outage_s": 8.0,
   "probes": 598,
   "availability": 98.33
  },
  "door-b3-https": {
   "longest_outage_s": 125.2,
   "probes": 157,
   "availability": 0.0
  },
  "vpn-staff-https": {
   "longest_outage_s": 12.0,
   "probes": 582,
   "availability": 97.42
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
   "probes": 157,
   "availability": 13.38
  },
  "door-b3-https": {
   "longest_outage_s": 111.5,
   "probes": 140,
   "availability": 0.0
  },
  "vpn-staff-https": {
   "longest_outage_s": 110.0,
   "probes": 147,
   "availability": 6.12
  }
 },
 "b3_uplink_cut": {
  "clinic-https": {
   "longest_outage_s": 8.0,
   "probes": 422,
   "availability": 97.63
  },
  "lab-internet": {
   "longest_outage_s": 89.5,
   "probes": 114,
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
   "probes": 347,
   "availability": 97.12
  },
  "lab-internet": {
   "longest_outage_s": 74.2,
   "probes": 95,
   "availability": 0.0
  },
  "door-b3-https": {
   "longest_outage_s": 74.7,
   "probes": 94,
   "availability": 0.0
  }
 },
 "firewall_restore_by_ansible_s": 28.5,
 "db_restore": {
  "restore_script_ms": 3866,
  "rto_s": 4.2,
  "backup": "campus_ops-20261129T001603Z.dump"
 },
 "siem_outage": {
  "buffered_alerts_delivered": 2,
  "delivery_after_restart_s": 0.1
 },
 "duration_s": 535.7
}
```

Note: Switch and door syslog is UDP: events sent while the manager is down are lost. campus-ops still has every door event; the NAC agent keeps its own JSON log on the switch.
