# Rehearsal run 2

Started 2026-11-28 18:35, took 3.1 minutes.

| Scenario | Passed | Checks |
| --- | --- | --- |
| nac | 22 | 22 |

**22 of 22 checks passed.**

## nac

- PASS: every port in its expected VLAN (21 ports: 802.1X, MAB, guest, quarantine, static)
- PASS: every 802.1X and MAB endpoint got its reserved DHCP address in that VLAN
- PASS: guest on the lobby port got a GUEST pool address
- PASS: the unknown device has no address (quarantine VLAN has no DHCP or gateway)
- PASS: wrong 802.1X password: port drops to quarantine
- PASS: correct password: back in HEALTH (VLAN 40) with its address
- PASS: disabled account (former.emp) is rejected by RADIUS
- PASS: j.tremblay logging in on the lab port (sw-b3 p2) gets OPS, VLAN 30: the VLAN follows the user
- PASS: lab port returns to LAB (VLAN 50) when r.chen logs back in
- PASS: rogue cloning the door controller's MAC on sw-b2: duplicate MAC detected
- PASS: the rogue's port stays in quarantine
- PASS: the real door controller keeps its PHYSEC VLAN
- PASS: Wazuh raises rule 100104 (level 12, MAC spoofing)
- PASS: rogue cloning the B3 meter's MAC on a B2 port: MAB rejected (entry bound to sw-b3:p4)
- PASS: the real meter is unaffected
- PASS: radius-1 down: ops-1 re-authenticates through radius-2
- PASS: both RADIUS servers down: a new login fails closed (quarantine)
- PASS: both down: already-authorised ports keep their VLAN (staff-1 still STAFF)
- PASS: both down: staff-1 still reaches campus-ops
- PASS: RADIUS back: lab-1 authorised again
- PASS: rogue bridge claiming STP root on sw-b2 p5: BPDU guard disables the port
- PASS: the campus root bridge is unchanged (sw-b1 still forwards to core-a)

```json
{
 "wait_for_baseline_s": 0.2,
 "ports_by_method": {
  "dot1x": 5,
  "mab": 9,
  "guest": 1,
  "static": 5,
  "quarantine": 1
 },
 "dot1x_time_to_vlan_s": 31.51,
 "dot1x_time_to_address_s": 33.17,
 "dot1x_login_to_vlan_s": 1.41,
 "duplicate_mac_detect_s": 0.05,
 "radius_failover_auth_s": 4.09,
 "no_radius_to_quarantine_s": 61.4,
 "recovery_after_radius_back_s": 1.45,
 "duration_s": 188.1
}
```
