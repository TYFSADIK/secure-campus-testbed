# Design

Kestrel Point is a fictional three-building campus. One file, `campus/campus.yaml`, describes it:
buildings and zones, VLANs, the firewall policy, switch ports, people, devices and VPN groups.
`campus/profiles.yaml` says what each kind of space needs (inspections, environmental limits,
access rules). `tools/render.py` turns both into every configuration the lab runs, so the network,
the RADIUS server, the firewall, the IDS, the SIEM and the facilities service cannot disagree.

## Topology

```
                                 internet (simulated)
                     203.0.113.6 · public web 198.51.100.10 · public DNS .53
                     home networks 192.0.2.0/24 for the three VPN users
                              │ wan                       │ wan
                    ┌─────────┴─────────┐   peer   ┌──────┴────────────┐
                    │      core-a       ├──────────┤      core-b       │
                    │ STP root, VRRP    │          │ standby           │
                    │ master            │          │                   │
                    │ nftables · dnsmasq · WireGuard · Suricata ·      │
                    │ ulogd · Wazuh agent (same config on both)        │
                    └──┬──────┬──────┬──┘          └──┬──────┬──────┬──┘
                       │b1    │b2    │b3              │b1    │b2    │b3
          ┌────────────┴──┐ ┌─┴─────────────┐ ┌───────┴───────┐   (each switch has
          │ sw-b1 (B1 HQ) │ │ sw-b2 (B2 ops)│ │ sw-b3 (B3     │    u1 to core-a and
          │ 802.1X / MAB  │ │ 802.1X / MAB  │ │ support)      │    u2 to core-b; STP
          └───────────────┘ └───────────────┘ └───────────────┘    blocks u2)
  B1: staff-1, admin-ws, cam-b1, door-b1, hvac-b1, guest-1, and the server room:
      campus-ops, db, radius-1, wazuh
  B2: ops-1, door-b2 (secure room), cam-b2, radius-2 (with the backup store), a rogue port
  B3: clinic-1, lab-1, fridge-b3, meter-b3, gen-b3, door-b3 (magazine and the other B3 doors)
```

30 nodes. In the rehearsal each one is a container wired by containerlab with no Docker network
at all (`network-mode: none`): the only paths between nodes are the lab links, so the segmentation
tests cannot be fooled by a management back door. The Proxmox build uses the same topology with one
host bridge per link.

## VLANs and addressing

| VLAN | Name | Subnet | Who |
| --- | --- | --- | --- |
| 10 | MGMT | 10.60.10.0/24 | switch management, network admins |
| 20 | STAFF | 10.60.20.0/24 | administrative staff |
| 30 | OPS | 10.60.30.0/24 | secure operations |
| 40 | HEALTH | 10.60.40.0/24 | clinic |
| 50 | LAB | 10.60.50.0/24 | laboratory |
| 61-63 | BMS-B1..B3 | 10.60.61-63.0/24 | building management, one VLAN per building |
| 71-73 | PHYSEC-B1..B3 | 10.60.71-73.0/24 | doors and cameras, one VLAN per building |
| 80 | GUEST | 10.60.80.0/24 | visitors, internet only |
| 100 | SERVERS | 10.60.100.0/24 | campus services |
| 999 | QUARANTINE | none | unauthenticated ports: no gateway, never trunked |

Gateways are `.1` (a VRRP virtual address), `.2` on core-a and `.3` on core-b. Device VLANs are per
building so a door controller in one building can only reach a device in another through the
firewall; on the same switch, device ports are isolated from each other.

## Network access control

```
 endpoint ──EAPOL──► hostapd (one per port) ──RADIUS──► NAC agent ──RADIUS──► radius-1 (B1)
                                                        │   │          └────► radius-2 (B2)
                         sets the port's VLAN from ◄────┘   └── MAB for devices that never
                         Tunnel-Private-Group-Id               speak EAPOL
```

* **802.1X (PEAP-MSCHAPv2)** for people. The VLAN comes from the person's department, so it follows
  the person to any port. Supplicants trust only the campus CA and the name `radius.kp.campus.test`.
* **MAB** for devices that cannot do 802.1X (doors, cameras, BMS). The allowed MACs come from the asset
  register, and each entry is bound to the switch port the register puts the device on, so a cloned
  MAC on any other port is rejected.
* **Fallbacks**: an unknown device stays in quarantine; on a lobby port it gets GUEST.
* **The NAC agent** (`services/nac-agent/nac_agent.py`) runs on every switch. hostapd's own dynamic
  VLAN cannot drive a VLAN-aware bridge port, so the agent relays hostapd's RADIUS packets unchanged
  to the first server that answers, reads the VLAN out of the Access-Accept and moves the port
  before hostapd sees the reply. It also does MAB, returns ports to quarantine on link down or
  logoff, and reports a MAC seen on two ports at once.
* **Switch hardening**: BPDU guard on access ports, quarantine VLAN never on a trunk, port isolation
  for device ports.

## Routing and firewall

The cores are a collapsed core: one VLAN-aware bridge with STP across the three building trunks and
the peer link, a routed interface per VLAN, and nftables between them. The ruleset is rendered from
the policy list in `campus.yaml`: default deny in both the input and forward chains, every allowed
flow listed with its source interface and subnet, every drop logged through NFLOG to JSON. The same
policy renders to an OPNsense `config.xml` (VLANs, CARP addresses, DHCP, rules) for the Proxmox
option of using OPNsense as the core.

The policy in one line per zone: staff, operations, health and lab reach campus-ops and DNS; staff and
lab reach the internet on 80/443, health on 443 only, operations not at all; device VLANs reach only
campus-ops (and doors send syslog to Wazuh); guests reach only the internet; the server VLAN talks
to itself. The full table is in [policy-matrix.md](policy-matrix.md).

## High availability

* **VRRP** (keepalived) for every gateway and the WAN address, in one sync group so they move
  together. core-a has priority 150, core-b 100, with a 15 s preempt delay.
* **STP** with core-a as root (priority 4096) and core-b next (8192). Each building switch forwards on
  its core-a uplink and blocks the core-b uplink until it is needed.
* **DHCP** on both cores with split pools and identical reservations, so an endpoint keeps its address
  whichever core answers.
* **WireGuard** with the same key on both cores, listening on the WAN virtual address: peers follow the
  active core.
* **Two RADIUS servers** in two buildings; the switches fail over between them.
* **Backups** of the campus-ops database go every two minutes to a store in the second building.

## Monitoring and response

```
 Suricata (both cores) ─eve.json─┐
 nftables drops ─ulogd JSON──────┤ Wazuh agent ──► Wazuh manager ──► active response: quarantine
 FreeRADIUS decisions ─JSON──────┘                 (rules 1001xx)     the source on both cores
 NAC agent, door controllers ─syslog─────────────►      │
                                                        └──► integration: incident (+ P1 work
                                                             order at level 10) in campus-ops
```

* **Suricata** watches the cores' campus bridge with campus rules: SYN sweeps and admin/database
  ports from device VLANs, guests probing the campus, a blocked domain, scanner user agents,
  Modbus writes to building controllers, database connections from outside the server VLAN.
* **Wazuh** decodes the NAC and door syslog, RADIUS decisions and Suricata alerts, and correlates:
  repeated authentication failures, a MAC on two ports, a badge denied three times.
* **Active response** puts the source address in an nftables set that both cores drop for ten
  minutes. An operator release (`kp-release`) holds until Wazuh's own timer ends.
* **campus-ops** receives alerts of level 8 and above as incidents, mapped to the asset that owns
  the address.

## Campus operations service

`services/campus-ops` (FastAPI and PostgreSQL) is the facilities and physical security side:

* **Asset register**: 30 assets, facility equipment and every networked device, with zone,
  criticality, address and MAC.
* **Zones with profiles**: an office, a server room, an operations floor, a clinic, a lab, a hangar,
  quarters, a utilities plant and a magazine each take their inspections and limits from their profile.
* **Readings and alarms**: sensors report; a reading outside its profile's limits opens an alarm and
  a work order (P1 if the limit is critical or the asset is). Silence for 30 s means offline. Mains
  loss without the generator picking up within 20 s escalates to P1.
* **Work orders**: open, assigned, in progress, on hold, completed, verified, closed, with role
  checks and separation of duties (whoever completed it cannot verify it).
* **Inspections**: scheduled from the profiles; overdue ones open work orders; a failed inspection
  opens a corrective order.
* **Access control**: door controllers sync an access list every 10 s and decide at the door
  (clearance, opening hours, two-person rule), so doors keep working when campus-ops is down. Every
  event is sequenced, queued and replayed until acknowledged.
* **Roles**: facility manager, technician, security officer, network admin, viewer, contractor
  (only their own orders, only in their zones), plus device and SIEM principals.
* **Audit**: every change goes into a hash-chained log, verifiable end to end, also shipped to Wazuh.
* **Backup and restore** to the second building, with SHA-256 checked both ways.

## What is not modelled

No DND site, system, standard or classified capability. Physical hardware (real switches, real door
hardware) is simulated. Limits and intervals in the profiles are sensible illustrations, not codes.
