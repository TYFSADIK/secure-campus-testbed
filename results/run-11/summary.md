# Rehearsal run 11

Started 2026-11-28 18:55, took 0.2 minutes.

| Scenario | Passed | Checks |
| --- | --- | --- |
| recovery | 3 | 4 |

**3 of 4 checks passed.**

## recovery

- PASS: baseline: every probe healthy before the failures
- PASS: core-a powered off: core-b takes every gateway (VRRP) and STP reroutes all three buildings
- PASS: core-b holds the gateway addresses
- FAIL: scenario ran to the end ("ValueError('too many values to unpack (expected 2, got 7)')")

```json
{
 "duration_s": 9.1
}
```
