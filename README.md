# Secure Campus Testbed: one system for the network, its security and its buildings

A secure three-building campus, shaped by the public description of National Defence's
**National Defence Secure Campus** project in the Defence Capabilities Blueprint, built as one
system: department VLANs with 802.1X, a redundant firewall core, a remote-access VPN, an IDS and a
SIEM that quarantine what they catch, and a facilities and physical security service that runs the
buildings themselves (assets, doors, sensors, inspections, work orders). One file describes the
campus; everything else is rendered from it, deployed by Ansible and tested by breaking it.

> Independent personal research by Taki Sadik. Not affiliated with, funded by, or submitted to DND
> or the CAF. The campus, its people, badges and devices are fictional; no DND site, system or
> standard is modelled. Project page:
> https://tyfsadik.org/work/defence/national-defence-secure-campus

![campus-ops dashboard during a test run: zones by building, open work orders, security incidents](docs/img/campus-ops-dashboard.jpg)

| Need | Here |
| --- | --- |
| Three-building topology | 30 nodes: two cores, three building switches, endpoints, devices, servers, VPN users, a simulated internet |
| Department VLANs | 14 VLANs; people get their department's VLAN by 802.1X wherever they plug in; devices get per-building BMS or PHYSEC VLANs |
| Inter-VLAN routing | collapsed core with VRRP gateways (keepalived) and STP across both cores |
| Firewall policies | one policy list rendered to nftables (and to an OPNsense config for the Proxmox option), default deny, drops logged |
| 802.1X | hostapd on every access port, a NAC agent for dynamic VLANs, MAB bound to switch ports, FreeRADIUS in two buildings |
| VPN | WireGuard on both cores, three user groups with their own rules |
| Monitoring and response | Suricata on both cores, Wazuh rules for NAC, doors, RADIUS and IDS events, active response that quarantines the source on both cores |
| Facilities (the register's requirements) | campus-ops: asset register, nine facility profiles, sensor alarms, work orders with role checks, inspections, door control with a two-person rule, a hash-chained audit trail, backups in another building |
| Automation | Ansible for every node; the same roles for the rehearsal and for Proxmox |
| Tests | 8 scenarios and 110 checks that break the campus on purpose and measure it |

## Results (local rehearsal)

| Measured | Result |
| --- | --- |
| Checks | **110 of 110** in 8 scenarios, after a clean rebuild ([results/run-2](results/run-2/summary.md)) |
| Segmentation | 267 probes from 15 sources (27 allowed flows, 240 blocked): 0 mismatches; the matrix itself got 11 probers quarantined by the IDS |
| 802.1X login to VLAN | 1.4 s; to a DHCP address in that VLAN about 1.7 s more |
| RADIUS failover | a login through radius-2 in 4.0 s with radius-1 down; with both down, new logins fail closed and logged-in users keep working |
| Cloned MAC | same switch: detected in 5 s, Wazuh level 12, real device unaffected; another switch: MAB refused (entries bound to ports) |
| Compromised door controller scanning servers | Suricata 0.08 s, Wazuh 1.8 s, quarantined on both cores 1.8 s, campus-ops incident with a P1 work order 2.2 s |
| Doors while quarantined or with campus-ops down | still decided at the door; 20 queued events delivered exactly once, in under 0.1 s once back |
| Badge suspension to the door refusing it | 1.1 s (doors sync every 10 s) |
| Vaccine fridge out of range to P1 work order | 1.3 s |
| core-a power loss | 8.8 s outage for every building, 15 s for a VPN user |
| core-a return (preempt) | 6 to 8 s, 27 s for a VPN user (one WireGuard re-handshake) |
| Building uplink cut, and restored | 8.0 s each (802.1D STP) |
| Firewall wiped on the active core | drift detected; Ansible restored it in 27 s |
| campus-ops database dropped | restored from the backup in the other building in 4.7 s, row counts and audit chain verified |
| SIEM down 60 s | agent events delivered after restart; switch and door syslog over UDP lost |
| Ansible | a second full run over 30 hosts changes nothing (217 s) |

The rehearsal found and fixed real faults on the way, all described in
[docs/04-testing.md](docs/04-testing.md). The two that would bite a real campus:

* **VRRP failover took 38 s instead of 9.** The new master's gratuitous ARPs went out while the
  building switches were still in STP's listening and learning states, so they were lost and clients
  kept the dead core's MAC until their ARP entries expired. Repeating them every 2 s fixed it.
* **VPN users did not follow a failover.** WireGuard peers move to the source address of the
  server's packets, and the cores answered from their own addresses rather than the shared one.
  Source NAT fixed the address but, clashing with the peer's own conntrack entry, could change the
  port. WireGuard now bypasses conntrack and its source address is rewritten statelessly.

## One system, 33 register entries

The register proposes the same five requirements for every Real Property campus project: facility
scope and zones, an asset register, work orders, inspections and access events, role-based access
with audit and backup, and outage and restore tests. One campus meets them once, with a facility
profile per kind of building. It demonstrates #89 National Defence Secure Campus directly, #41 (the
Petawawa CIS building, tagged Access Management Systems) through network access control, and 31 more
through the office, secure operations, health, laboratory, hangar, accommodation, utilities and
magazine profiles. The list, and the seven Real Property entries it does not cover, are in
[docs/register-coverage.md](docs/register-coverage.md).

## Quick start

```bash
./local/rehearse.sh up      # Docker (5 GB) + containerlab: renders, builds, deploys, runs Ansible
./local/rehearse.sh test    # all scenarios, about 18 minutes; results/run-N/
```

## Docs

1. [Design](docs/01-design.md): topology, VLANs, NAC, firewall, HA, monitoring, campus-ops
2. [Build on Proxmox](docs/02-proxmox.md)
3. [Local rehearsal](docs/03-rehearsal.md)
4. [Testing and results](docs/04-testing.md)
5. [Operator guide](docs/05-operations.md)
6. [Threat model](docs/06-threat-model.md)
- [Policy matrix](docs/policy-matrix.md), [register coverage](docs/register-coverage.md),
  [requirements traceability](docs/traceability.md)

## Repository map

```
campus/            campus.yaml (the campus), profiles.yaml (facility profiles), register-coverage.yaml
tools/             render.py (everything from campus/), pki.sh, nac-status.sh
images/            the node image and the Wazuh manager image
ansible/           site.yml and roles: core, switch, endpoint, radius, wazuh, db, campus_ops, devices, ...
services/          nac-agent, campus-ops (FastAPI), door controller and sensor simulators, probe tool
local/             rehearse.sh
proxmox/           create-lab.sh, bootstrap.sh
tests/             unit tests (31) and the rehearsal scenarios
results/           rehearsal reports
```

## Status

- Rehearsed for real: 30 containers on Docker (Colima, Apple M2, 5 GB), 110 of 110 checks after a
  clean `down` and `up`.
- Unit tests: 31 (renderer, door and work-order logic, the NAC agent's RADIUS handling).
- Ansible: a second full run over all 30 hosts changes nothing.
- Not yet run: the Proxmox build and the OPNsense core option. Wazuh runs as the manager only;
  its indexer and dashboard belong to the Proxmox build.

MIT licence. Third-party software is installed, not redistributed: [CREDITS.md](CREDITS.md).
