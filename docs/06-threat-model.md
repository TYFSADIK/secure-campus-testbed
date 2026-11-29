# Threat model

Scope: the lab campus as built here. Assets that matter: the secure operations VLAN and rooms, the
clinic, the magazine and utilities plant, the campus-ops database (who went where, what is broken),
and the network itself.

| Threat | Where | Control in this lab | Tested |
| --- | --- | --- | --- |
| Someone plugs a laptop into a wall port | any access port | 802.1X or quarantine (VLAN 999, no gateway, never trunked); lobby ports give GUEST only | `nac`, `segmentation` (rogue with a self-assigned OPS address reaches nothing) |
| Stolen or guessed password | 802.1X | PEAP to RADIUS; Wazuh correlates 5 rejects per user or port (100162, 100103) into an incident | `ids` |
| Former staff | 802.1X, doors | disabled in campus.yaml: RADIUS rejects, doors deny `badge_disabled`, incident on use | `nac`, `physical` |
| Evil-twin authenticator harvesting passwords | 802.1X | supplicants trust only the campus CA and the RADIUS name | config (`wpa.conf`) |
| Cloned device MAC (MAB weakness) | device ports | MAB entries bound to their switch port; duplicate MAC on one switch reported (level 12) and the newer port quarantined | `nac` |
| Rogue switch or STP root hijack | access port | BPDU guard disables the port | `nac` |
| Compromised camera or door controller moving laterally | device VLANs | per-building device VLANs, port isolation, firewall allows campus-ops only, Suricata rules on scans and admin ports, active response quarantines the source on both cores | `ids`, `segmentation` |
| Malware calling home | workstations | Suricata DNS rule for the blocked domain, quarantine, incident | `ids` |
| Guest attacking the campus | GUEST | internet-only policy, Suricata rule for guest-to-campus attempts | `segmentation` |
| VPN user reaching too far | WireGuard | per-group source ranges and rules; split tunnel | `segmentation`, `vpn` |
| Contractor abusing BMS access | VPN to BMS | contractor reaches only BMS on 443/502; every Modbus write raises an alert | `vpn` |
| Tampering with records | campus-ops database | hash-chained audit, verification shows the first broken row; audit also shipped to Wazuh | `facilities` |
| Bad change or wiped firewall | cores | ruleset rendered and reviewed in git; drift check; Ansible restores | `recovery` |
| Losing a core, an uplink, RADIUS, the database, the SIEM | infrastructure | VRRP + STP, two RADIUS servers, backups in another building, agent buffering | `recovery`, `nac` |
| Doors failing when the network or campus-ops fails | physical security | decision at the door from a cached list, queued events replayed exactly once | `physical`, `ids` |

## Known gaps

* **MAC spoofing across switches is caught only by port binding.** A device whose MAC is cloned on
  its own port, after unplugging it, would pass MAB. The offline alarm in campus-ops shows the
  original device went silent; there is no device fingerprinting.
* **UDP syslog from switches and doors is lost while Wazuh is down.** Agent-collected logs are
  buffered. campus-ops keeps every door event regardless.
* **802.1D STP, not RSTP.** Linux kernel STP takes about 8 s to move to a standby uplink. Real
  switches, or mstpd, use RSTP and take under a second.
* **An existing 802.1X session keeps its VLAN while RADIUS is unreachable,** until hostapd gives up
  (about 60 s in the test). New logins fail closed.
* **Active response quarantines by IP.** A device that changes address after being blocked needs the
  NAC side as well; the duplicate-MAC and MAB-binding checks cover part of that.
* **Lab credentials and certificates** are generated locally into `.secrets/` and never committed.
  There is no HSM, no OCSP and no MFA here; the ICAM testbed covers identity in depth.
