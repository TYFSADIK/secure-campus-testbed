# Credits

This repository contains only original code and configuration. It installs, but does not
redistribute, the following projects (each under its own licence):

| Project | Use | Licence |
| --- | --- | --- |
| [Debian](https://www.debian.org/) | base image for every node | various free licences |
| [containerlab](https://containerlab.dev/) | wiring the rehearsal topology | BSD-3-Clause |
| [hostapd and wpa_supplicant](https://w1.fi/) | 802.1X authenticator and supplicant | BSD-3-Clause |
| [FreeRADIUS](https://freeradius.org/) | RADIUS servers | GPL-2.0 |
| [nftables](https://netfilter.org/projects/nftables/), [ulogd](https://netfilter.org/projects/ulogd/) | firewall and drop logging | GPL-2.0 |
| [keepalived](https://www.keepalived.org/) | VRRP | GPL-2.0 |
| [dnsmasq](https://thekelleys.org.uk/dnsmasq/doc.html) | DHCP and DNS | GPL-2.0/3.0 |
| [WireGuard](https://www.wireguard.com/) | remote access VPN | GPL-2.0 (kernel), various (tools) |
| [Suricata](https://suricata.io/) | IDS | GPL-2.0 |
| [Wazuh](https://wazuh.com/) | SIEM, agents, active response | GPL-2.0 |
| [PostgreSQL](https://www.postgresql.org/) | campus-ops database | PostgreSQL Licence |
| [FastAPI](https://fastapi.tiangolo.com/), [Uvicorn](https://www.uvicorn.org/), [psycopg](https://www.psycopg.org/) | campus-ops service | MIT, BSD-3-Clause, LGPL-3.0 |
| [Ansible](https://www.ansible.com/) | configuration of every node | GPL-3.0 |
| [OPNsense](https://opnsense.org/) | optional core for the Proxmox build (config only) | BSD-2-Clause |

Project names and investment-area tags of the Defence Capabilities Blueprint come from the public
catalogue published by National Defence. Everything about the campus itself is fictional.
