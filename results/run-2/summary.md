# Rehearsal run 2

Started 2026-11-28 21:17, took 18.0 minutes.

| Scenario | Passed | Checks |
| --- | --- | --- |
| nac | 22 | 22 |
| segmentation | 3 | 3 |
| vpn | 9 | 9 |
| ids | 13 | 13 |
| physical | 16 | 16 |
| facilities | 30 | 30 |
| recovery | 16 | 16 |
| ansible | 1 | 1 |

**110 of 110 checks passed.**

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
 "wait_for_baseline_s": 0.3,
 "ports_by_method": {
  "dot1x": 5,
  "mab": 9,
  "guest": 1,
  "static": 5,
  "quarantine": 1
 },
 "dot1x_time_to_vlan_s": 31.39,
 "dot1x_time_to_address_s": 33.05,
 "dot1x_login_to_vlan_s": 1.39,
 "duplicate_mac_detect_s": 5.16,
 "radius_failover_auth_s": 4.02,
 "no_radius_to_quarantine_s": 60.1,
 "recovery_after_radius_back_s": 31.4,
 "duration_s": 217.2
}
```

## segmentation

- PASS: segmentation matrix: 267 probes from 15 sources (27 should pass, 240 should be blocked)
- PASS: port isolation: door-b1 cannot reach cam-b1 although both are in PHYSEC-B1 on sw-b1
- PASS: dropped flows are logged as JSON at the core (NFLOG to ulogd)

```json
{
 "matrix_probes": 267,
 "matrix_mismatches": 0,
 "matrix_seconds": 33.7,
 "sources_quarantined_by_the_ids_during_the_matrix": 11,
 "duration_s": 45.8
}
```

Note: Probing blocked admin and database ports from device VLANs and workstations trips Suricata; Wazuh then quarantines the prober at both cores. The matrix runs allowed flows first for that reason.

## vpn

- PASS: vpn-staff: WireGuard handshake with the core in the last 3 minutes
- PASS: vpn-staff: still talking to the shared WAN address, so it follows a core failover
- PASS: vpn-contractor: WireGuard handshake with the core in the last 3 minutes
- PASS: vpn-contractor: still talking to the shared WAN address, so it follows a core failover
- PASS: vpn-admin: WireGuard handshake with the core in the last 3 minutes
- PASS: vpn-admin: still talking to the shared WAN address, so it follows a core failover
- PASS: bms-contractor over VPN: Modbus read and setpoint write to the B1 air handler work
- PASS: the Modbus write is still seen: Suricata 9100006 -> Wazuh 100141 (level 8)
- PASS: bms-contractor cannot reach staff workstations or campus-ops

```json
{
 "core-a_active_vpn_peers": 3,
 "core-b_active_vpn_peers": 1,
 "duration_s": 2.5
}
```

## ids

- PASS: door controller scanning 10.60.100.10: Suricata alert reaches Wazuh as rule 100140 (level 10)
- PASS: active response puts the door controller in quarantine on both cores
- PASS: campus-ops opens an incident naming the asset (KP-B1-DOOR-01) with a P1 work order
- PASS: while quarantined the controller cannot reach campus-ops
- PASS: quarantined controller still decides at the door from its cache (a.moreau granted B1-ADMIN)
- PASS: and queues the event for later
- PASS: released: the queued events are delivered
- PASS: lab-1 resolving c2.badactor.test: Suricata 9100004 -> Wazuh 100140
- PASS: lab-1 is quarantined at the core
- PASS: incident opened for lab-1
- PASS: 6 wrong passwords for s.nguyen: Wazuh correlates them (RADIUS 100162 and/or NAC 100103, level 10)
- PASS: the guessing port never left quarantine
- PASS: password guessing becomes a campus-ops incident

```json
{
 "scan_to_suricata_alert_s": 0.08,
 "scan_to_wazuh_alert_s": 1.81,
 "first_signature": "KP device VLAN host opened an admin or database port",
 "scan_to_quarantine_s": 1.84,
 "scan_to_incident_s": 2.23,
 "queue_drain_after_release_s": 1.13,
 "dns_c2_to_wazuh_s": 0.79,
 "guessing_rules": [
  "100103"
 ],
 "duration_s": 41.6
}
```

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
 "door_event_to_incident_s": 1.24,
 "suspension_to_door_s": 1.11,
 "outage_queue_drain_s": 0.06,
 "duration_s": 49.4
}
```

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
- PASS: generator running and mains back: generator alarm cleared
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
- PASS: technician records 'Foam fire suppression test': next due date moves 180 days ahead
- PASS: a failed inspection opens a corrective work order
- PASS: a viewer cannot record inspections (403)
- PASS: audit chain verifies (255 entries)
- PASS: one audit row edited in the database: verification fails at that row
- PASS: row put back: chain verifies again
- PASS: lifecycle report available

```json
{
 "fridge_breach_to_alarm_s": 1.28,
 "silence_to_offline_alarm_s": 32.7,
 "mains_loss_to_generator_failed_s": 23.79,
 "audit_entries": 255,
 "lifecycle": {
  "work_orders": [
   {
    "status": "assigned",
    "priority": "P4",
    "n": 2
   },
   {
    "status": "closed",
    "priority": "P3",
    "n": 2
   },
   {
    "status": "completed",
    "priority": "P3",
    "n": 4
   },
   {
    "status": "in_progress",
    "priority": "P3",
    "n": 2
   },
   {
    "status": "open",
    "priority": "P1",
    "n": 60
   },
   {
    "status": "open",
    "priority": "P2",
    "n": 14
   },
   {
    "status": "open",
    "priority": "P3",
    "n": 5
   }
  ],
  "mttr_s": [
   {
    "priority": "P3",
    "s": 812.1,
    "n": 6
   }
  ],
  "inspections": {
   "total": 19,
   "in_date": 14
  },
  "access": [
   {
    "result": "granted",
    "n": 55
   },
   {
    "result": "forced",
    "n": 2
   },
   {
    "result": "denied",
    "n": 30
   },
   {
    "result": "held",
    "n": 2
   },
   {
    "result": "pending",
    "n": 2
   }
  ],
  "alarms": [
   {
    "kind": "generator_failed",
    "open": 0,
    "total": 2
   },
   {
    "kind": "mains_lost",
    "open": 0,
    "total": 2
   },
   {
    "kind": "threshold",
    "open": 0,
    "total": 4
   },
   {
    "kind": "offline",
    "open": 0,
    "total": 8
   }
  ]
 },
 "duration_s": 74.7
}
```

## recovery

- PASS: baseline: every probe healthy before the failures
- PASS: core-a powered off: core-b takes every gateway (VRRP) and STP reroutes all three buildings, VPN users included
- PASS: core-b holds the gateway addresses
- PASS: core-a back: it takes the gateways back (preempt)
- PASS: every probe, the VPN user's included, was back within 60 s of core-a returning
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
   "probes": 79,
   "availability": 86.08
  },
  "clinic-https": {
   "longest_outage_s": 8.8,
   "probes": 79,
   "availability": 86.08
  },
  "ops-dns": {
   "longest_outage_s": 8.8,
   "probes": 79,
   "availability": 86.08
  },
  "lab-internet": {
   "longest_outage_s": 8.8,
   "probes": 79,
   "availability": 86.08
  },
  "door-b3-https": {
   "longest_outage_s": 8.8,
   "probes": 79,
   "availability": 86.08
  },
  "vpn-staff-https": {
   "longest_outage_s": 15.3,
   "probes": 55,
   "availability": 65.45
  }
 },
 "core_a_return": {
  "staff-https": {
   "longest_outage_s": 7.2,
   "probes": 166,
   "availability": 94.58
  },
  "clinic-https": {
   "longest_outage_s": 7.2,
   "probes": 166,
   "availability": 94.58
  },
  "ops-dns": {
   "longest_outage_s": 6.4,
   "probes": 169,
   "availability": 95.27
  },
  "lab-internet": {
   "longest_outage_s": 7.2,
   "probes": 166,
   "availability": 94.58
  },
  "door-b3-https": {
   "longest_outage_s": 8.0,
   "probes": 163,
   "availability": 93.87
  },
  "vpn-staff-https": {
   "longest_outage_s": 26.5,
   "probes": 71,
   "availability": 42.25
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
   "probes": 48,
   "availability": 79.17
  },
  "lab-internet": {
   "longest_outage_s": 8.0,
   "probes": 48,
   "availability": 79.17
  },
  "door-b3-https": {
   "longest_outage_s": 8.0,
   "probes": 48,
   "availability": 79.17
  }
 },
 "firewall_restore_by_ansible_s": 26.7,
 "db_restore": {
  "restore_script_ms": 4409,
  "rto_s": 4.7,
  "backup": "campus_ops-20261129T022624Z.dump"
 },
 "siem_outage": {
  "buffered_alerts_delivered": 2,
  "delivery_after_restart_s": 0.1
 },
 "duration_s": 215.0
}
```

Note: Switch and door syslog is UDP: events sent while the manager is down are lost. campus-ops still has every door event; the NAC agent keeps its own JSON log on the switch.

## ansible

- PASS: second Ansible run over all 30 hosts changes nothing and fails nothing

```json
{
 "ansible_full_run_s": 215.9,
 "ansible_hosts": 30,
 "duration_s": 434.5
}
```
