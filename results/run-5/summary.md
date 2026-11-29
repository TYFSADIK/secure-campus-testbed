# Rehearsal run 5

Started 2026-11-28 18:40, took 0.8 minutes.

| Scenario | Passed | Checks |
| --- | --- | --- |
| segmentation | 3 | 3 |

**3 of 3 checks passed.**

## segmentation

- PASS: segmentation matrix: 267 probes from 15 sources (27 should pass, 240 should be blocked)
- PASS: port isolation: door-b1 cannot reach cam-b1 although both are in PHYSEC-B1 on sw-b1
- PASS: dropped flows are logged as JSON at the core (NFLOG to ulogd)

```json
{
 "matrix_probes": 267,
 "matrix_mismatches": 0,
 "matrix_seconds": 33.9,
 "sources_quarantined_by_the_ids_during_the_matrix": 11,
 "duration_s": 46.2
}
```

Note: Probing blocked admin and database ports from device VLANs and workstations trips Suricata; Wazuh then quarantines the prober at both cores. The matrix runs allowed flows first for that reason.
