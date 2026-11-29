# Rehearsal run 10

Started 2026-11-28 18:52, took 1.9 minutes.

| Scenario | Passed | Checks |
| --- | --- | --- |
| facilities | 28 | 29 |

**28 of 29 checks passed.**

## facilities

- PASS: vaccine fridge at 9.4 C (limit 2-8): critical alarm in the clinic
- PASS: and a P1 work order
- PASS: fridge back to 4.6 C: alarm cleared (the work order stays for the technician)
- PASS: boiler at 2.9 bar (limit 1.0-2.5): critical alarm in the utilities plant
- PASS: B1 air handler stops reporting: offline alarm and P2 work order
- FAIL: it reports again: offline alarm cleared (null)
- PASS: mains lost on the B3 feeder: mains alarm
- PASS: generator still stopped 20 s later: 'generator failed to start' P1
- PASS: feeder restored: mains alarm cleared
- PASS: facility manager creates a work order
- PASS: a viewer cannot create work orders (403)
- PASS: cannot close an order that was never worked (409)
- PASS: manager assigns it to the technician
- PASS: someone else cannot start the technician's order (403)
- PASS: technician starts it
- PASS: completion without a note is refused (409)
- PASS: technician completes it with a note
- PASS: technician cannot verify their own work (403, separation of duties)
- PASS: manager verifies and closes it
- PASS: contractor sees no work orders that are not theirs
- PASS: contractor can work the boiler order in B3-PLANT but not one in the B1 lobby (403)
- PASS: overdue inspections are listed
- PASS: technician records 'Switchgear infrared scan': next due date moves 365 days ahead
- PASS: a failed inspection opens a corrective work order
- PASS: a viewer cannot record inspections (403)
- PASS: audit chain verifies (179 entries)
- PASS: one audit row edited in the database: verification fails at that row
- PASS: row put back: chain verifies again
- PASS: lifecycle report available

```json
{
 "fridge_breach_to_alarm_s": 0.06,
 "silence_to_offline_alarm_s": 31.65,
 "mains_loss_to_generator_failed_s": 23.87,
 "audit_entries": 179,
 "lifecycle": {
  "work_orders": [
   {
    "status": "assigned",
    "priority": "P4",
    "n": 1
   },
   {
    "status": "closed",
    "priority": "P3",
    "n": 1
   },
   {
    "status": "completed",
    "priority": "P3",
    "n": 2
   },
   {
    "status": "in_progress",
    "priority": "P3",
    "n": 1
   },
   {
    "status": "open",
    "priority": "P1",
    "n": 35
   },
   {
    "status": "open",
    "priority": "P2",
    "n": 12
   },
   {
    "status": "open",
    "priority": "P3",
    "n": 6
   }
  ],
  "mttr_s": [
   {
    "priority": "P3",
    "s": 1893.7,
    "n": 3
   }
  ],
  "inspections": {
   "total": 19,
   "in_date": 13
  },
  "access": [
   {
    "result": "granted",
    "n": 39
   },
   {
    "result": "forced",
    "n": 1
   },
   {
    "result": "denied",
    "n": 19
   },
   {
    "result": "held",
    "n": 1
   },
   {
    "result": "pending",
    "n": 2
   }
  ],
  "alarms": [
   {
    "kind": "mains_lost",
    "open": 0,
    "total": 1
   },
   {
    "kind": "threshold",
    "open": 0,
    "total": 2
   },
   {
    "kind": "offline",
    "open": 5,
    "total": 9
   },
   {
    "kind": "generator_failed",
    "open": 1,
    "total": 1
   }
  ]
 },
 "duration_s": 111.2
}
```
