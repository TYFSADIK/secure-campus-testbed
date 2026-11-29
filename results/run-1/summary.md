# Rehearsal run 1

Started 2026-11-28 18:31, took 2.3 minutes.

| Scenario | Passed | Checks |
| --- | --- | --- |
| nac | 18 | 21 |

**18 of 21 checks passed.**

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
- FAIL: the real door controller keeps its PHYSEC VLAN (999)
- PASS: Wazuh raises rule 100104 (level 12, MAC spoofing)
- PASS: rogue cloning the B3 meter's MAC on a B2 port: MAB rejected (entry bound to sw-b3:p4)
- PASS: the real meter is unaffected
- PASS: radius-1 down: ops-1 re-authenticates through radius-2
- FAIL: both RADIUS servers down: a new login fails closed (quarantine) (50)
- PASS: both down: already-authorised ports keep their VLAN (staff-1 still STAFF)
- PASS: both down: staff-1 still reaches campus-ops
- PASS: RADIUS back: lab-1 authorised again
- FAIL: rogue bridge sending BPDUs on sw-b2 p5: BPDU guard disables the port ("state forwarding")

```json
{
 "ports_by_method": {
  "dot1x": 5,
  "mab": 9,
  "guest": 1,
  "static": 5,
  "quarantine": 1
 },
 "dot1x_time_to_vlan_s": 31.63,
 "dot1x_time_to_address_s": 33.29,
 "duplicate_mac_detect_s": 5.27,
 "radius_failover_auth_s": 4.03,
 "recovery_after_radius_back_s": 0.11,
 "duration_s": 135.1
}
```
