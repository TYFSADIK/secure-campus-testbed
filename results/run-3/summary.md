# Rehearsal run 3

Started 2026-11-28 18:38, took 0.7 minutes.

| Scenario | Passed | Checks |
| --- | --- | --- |
| segmentation | 2 | 3 |
| vpn | 6 | 6 |

**8 of 9 checks passed.**

## segmentation

- FAIL: segmentation matrix: 273 probes from 15 sources (27 should pass, 246 should be blocked) (["vpn-contractor -> BMS-B1 host hvac-b1 tcp/443: expected allow, got deny", "vpn-contractor -> BMS-B1 modbus hvac-b1 tcp/502: expected allow, got deny", "vpn-contractor -> BMS-B3 host fridge-b3 tcp/443: expected allow, got deny", "vpn-contractor -> BMS-B3 modbus fridge-b3 tcp/502: expected allow, go)
- PASS: port isolation: door-b1 cannot reach cam-b1 although both are in PHYSEC-B1 on sw-b1
- PASS: dropped flows are logged as JSON at the core (NFLOG to ulogd)

```json
{
 "matrix_probes": 273,
 "matrix_mismatches": 11,
 "matrix_seconds": 37.1,
 "duration_s": 39.0
}
```

## vpn

- PASS: vpn-staff: WireGuard handshake with the core in the last 3 minutes
- PASS: vpn-contractor: WireGuard handshake with the core in the last 3 minutes
- PASS: vpn-admin: WireGuard handshake with the core in the last 3 minutes
- PASS: bms-contractor over VPN: Modbus read and setpoint write to the B1 air handler work
- PASS: the Modbus write is still seen: Suricata 9100006 -> Wazuh 100141 (level 8)
- PASS: bms-contractor cannot reach staff workstations or campus-ops

```json
{
 "core-a_active_vpn_peers": 3,
 "core-b_active_vpn_peers": 0,
 "duration_s": 3.0
}
```
