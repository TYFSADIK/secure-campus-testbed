# Rehearsal run 2

Started 2026-11-28 20:48, took 1.1 minutes.

| Scenario | Passed | Checks |
| --- | --- | --- |
| facilities | 29 | 29 |

**29 of 29 checks passed.**

## facilities

- PASS: vaccine fridge at 9.4 C (limit 2-8): critical alarm in the clinic
- PASS: and a P1 work order
- PASS: fridge back to 4.6 C: alarm cleared (the work order stays for the technician)
- PASS: boiler at 2.9 bar (limit 1.0-2.5): critical alarm in the utilities plant
- PASS: B1 air handler stops reporting: offline alarm and P2 work order
- PASS: it reports again: offline alarm cleared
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
- PASS: contractor sees only work orders assigned to them
- PASS: contractor can work the boiler order in B3-PLANT but not one in the B1 lobby (403)
- PASS: overdue inspections are listed
- PASS: technician records 'Fire extinguisher visual check': next due date moves 30 days ahead
- PASS: a failed inspection opens a corrective work order
- PASS: a viewer cannot record inspections (403)
- PASS: audit chain verifies (812 entries)
- PASS: one audit row edited in the database: verification fails at that row
- PASS: row put back: chain verifies again
- PASS: lifecycle report available

```json
{
 "fridge_breach_to_alarm_s": 0.65,
 "silence_to_offline_alarm_s": 34.83,
 "mains_loss_to_generator_failed_s": 8.52,
 "audit_entries": 812,
 "lifecycle": {
  "work_orders": [
   {
    "status": "assigned",
    "priority": "P4",
    "n": 6
   },
   {
    "status": "closed",
    "priority": "P3",
    "n": 6
   },
   {
    "status": "completed",
    "priority": "P3",
    "n": 8
   },
   {
    "status": "in_progress",
    "priority": "P3",
    "n": 6
   },
   {
    "status": "open",
    "priority": "P1",
    "n": 181
   },
   {
    "status": "open",
    "priority": "P2",
    "n": 47
   }
  ],
  "mttr_s": [
   {
    "priority": "P3",
    "s": 3137.4,
    "n": 14
   }
  ],
  "inspections": {
   "total": 19,
   "in_date": 19
  },
  "access": [
   {
    "result": "granted",
    "n": 188
   },
   {
    "result": "forced",
    "n": 6
   },
   {
    "result": "denied",
    "n": 94
   },
   {
    "result": "held",
    "n": 6
   },
   {
    "result": "pending",
    "n": 7
   }
  ],
  "alarms": [
   {
    "kind": "mains_lost",
    "open": 0,
    "total": 6
   },
   {
    "kind": "threshold",
    "open": 0,
    "total": 12
   },
   {
    "kind": "offline",
    "open": 0,
    "total": 30
   },
   {
    "kind": "generator_failed",
    "open": 1,
    "total": 1
   }
  ]
 },
 "duration_s": 68.0
}
```
