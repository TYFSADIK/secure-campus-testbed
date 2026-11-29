# Requirements traceability

Two sources of requirements:

* **E**: the enterprise networking and cybersecurity brief (three buildings, VLANs, inter-VLAN routing,
  firewall policies, 802.1X, VPN, monitoring, segmentation and recovery tests).
* **R**: the requirements the DCB project register proposes for National Defence Secure Campus
  (#89) and the other Real Property campus projects (the same five requirements for each).

Every requirement maps to what implements it and to the rehearsal check that shows it working
(scenario names are the files in `results/run-N/`).

| # | Requirement | Implemented by | Shown by |
| --- | --- | --- | --- |
| E1 | Three-building topology | `campus.yaml` buildings and switches; `build/clab/campus.clab.yml`; [design](01-design.md) | every scenario runs on it |
| E2 | Separate VLANs for departments | 14 VLANs; 802.1X VLAN from the person's department; per-building device VLANs | `nac`: every port in its expected VLAN; VLAN follows the user |
| E3 | Inter-VLAN routing | collapsed core, routed VLAN interfaces, VRRP gateways, DHCP per VLAN | `nac`: reserved addresses; `segmentation`: 27 allowed flows pass |
| E4 | Firewall policies | `policy:` in campus.yaml rendered to nftables (and OPNsense) | `segmentation`: 267 probes, every allowed flow passes and every other is blocked |
| E5 | 802.1X authentication | hostapd per port, NAC agent, FreeRADIUS pair, PEAP with server-certificate checking, MAB bound to ports | `nac`: wrong password, disabled account, MAC cloning, RADIUS failover, fail-closed |
| E6 | VPN access | WireGuard on the cores, three groups with their own firewall rules | `vpn`, `segmentation` (VPN sources), `recovery` (VPN through a core failure) |
| E7 | Monitor traffic and security events | Suricata, NFLOG drop logs, RADIUS and NAC logs, Wazuh rules, active response, campus-ops incidents | `ids`: scan to quarantine and incident, DNS lookup of a blocked domain, password guessing |
| E8 | Test segmentation and recovery | the rehearsal | `segmentation`, `recovery` |
| E9 | Ansible | every node configured by `ansible/site.yml` | `ansible`: second run changes nothing; `recovery`: Ansible restores a flushed firewall |
| E10 | Proxmox | `proxmox/` build (not yet run) | not yet tested |
| E11 | Packet Tracer / GNS3 | containerlab plays this role with real Linux network stacks; the topology file is generated | every scenario runs on it |
| R1 | Facility scope, users, zones, asset inventory, utilities, constraints | `campus.yaml` (zones, people), `profiles.yaml` (nine facility profiles, assets) | campus-ops seed; dashboard |
| R2 | Rooms, assets, maintenance requests, inspections, access events (fictional) | campus-ops schema and API | `facilities`, `physical` |
| R3 | Asset register, work-order workflow, inspection schedule, dashboard | campus-ops: assets, work orders with lifecycle, inspections from profiles, `/dashboard` | `facilities`: lifecycle with role checks, inspections due/complete/fail |
| R4 | Role-based access, audit, backup, availability, safety/environmental checks | roles and permissions, hash-chained audit, backups to B2, profile limits and alarms, HA network | `facilities`: 403s, audit tamper test; `recovery`: restore; `facilities`: fridge, boiler, mains |
| R5 | Outage scenarios, work-order lifecycle, access-control logic, restore | the rehearsal | `facilities` (device offline, mains loss), `physical` (doors, campus-ops down), `recovery` (database restore) |

Acceptance evidence asked for by the register, and where it is:

| Evidence | Where |
| --- | --- |
| Requirements-to-test traceability | this page |
| Architecture and data-flow diagrams | [01-design.md](01-design.md) |
| Deployable source and configuration | the repository; `./local/rehearse.sh up` |
| Repeatable test report | `./local/rehearse.sh test`, `results/` |
| Security and threat model | [06-threat-model.md](06-threat-model.md) |
| Monitoring and recovery evidence | `results/run-N/ids.json`, `recovery.json` |
| Operator and user guide | [05-operations.md](05-operations.md) |
| Limitations and provenance | README, [register-coverage.md](register-coverage.md) |
