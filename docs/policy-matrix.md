# Policy matrix

Rendered by `tools/render.py` from `campus/campus.yaml`. Default deny: a flow that is not
listed here is dropped and logged at the core.

## VLANs

| VLAN | Name | Subnet | Gateway (VIP) | Purpose |
| --- | --- | --- | --- | --- |
| 10 | MGMT | 10.60.10.0/24 | 10.60.10.1 | network device management |
| 20 | STAFF | 10.60.20.0/24 | 10.60.20.1 | administrative staff workstations |
| 30 | OPS | 10.60.30.0/24 | 10.60.30.1 | secure operations workstations |
| 40 | HEALTH | 10.60.40.0/24 | 10.60.40.1 | clinic workstations and medical devices |
| 50 | LAB | 10.60.50.0/24 | 10.60.50.1 | research laboratory |
| 61 | BMS-B1 | 10.60.61.0/24 | 10.60.61.1 | building management (B1) |
| 62 | BMS-B2 | 10.60.62.0/24 | 10.60.62.1 | building management (B2) |
| 63 | BMS-B3 | 10.60.63.0/24 | 10.60.63.1 | building management (B3) |
| 71 | PHYSEC-B1 | 10.60.71.0/24 | 10.60.71.1 | door controllers (B1) |
| 72 | PHYSEC-B2 | 10.60.72.0/24 | 10.60.72.1 | door controllers (B2) |
| 73 | PHYSEC-B3 | 10.60.73.0/24 | 10.60.73.1 | door controllers (B3) |
| 80 | GUEST | 10.60.80.0/24 | 10.60.80.1 | visitors |
| 100 | SERVERS | 10.60.100.0/24 | 10.60.100.1 | campus services |
| 999 | QUARANTINE | - | none | unauthenticated ports |

## Allowed flows

| From | To | Ports | Note |
| --- | --- | --- | --- |
| STAFF | campus-ops, dns | service ports |  |
| STAFF | internet | tcp/80, tcp/443 |  |
| OPS | campus-ops, dns | service ports |  |
| HEALTH | campus-ops, dns | service ports |  |
| HEALTH | internet | tcp/443 | provincial health portal only uses HTTPS |
| LAB | campus-ops, dns | service ports |  |
| LAB | internet | tcp/80, tcp/443 |  |
| BMS | campus-ops | service ports |  |
| PHYSEC | campus-ops | service ports |  |
| PHYSEC | wazuh | udp/514 |  |
| GUEST | internet | tcp/80, tcp/443, udp/53 |  |
| MGMT | radius-1, radius-2, dns | service ports |  |
| MGMT | wazuh | udp/514 |  |
| SERVERS | internet | tcp/80, tcp/443 |  |
| SERVERS | SERVERS | any |  |
| vpn:remote-staff | campus-ops, dns | service ports |  |
| vpn:bms-contractor | BMS | tcp/443, tcp/502 | BMS web UI and Modbus/TCP |
| vpn:netadmin | MGMT | tcp/22, tcp/443 |  |
| vpn:netadmin | SERVERS | tcp/22, tcp/443 |  |

## Segmentation probes (267)

The rehearsal runs each probe from a real endpoint and compares the result.

| From class | Endpoint | Target | Port | Expected |
| --- | --- | --- | --- | --- |
| BMS:B1 | hvac-b1 | campus-ops https | tcp/443 | allow |
| BMS:B1 | hvac-b1 | db postgres | tcp/5432 | deny |
| BMS:B1 | hvac-b1 | wazuh agent port | tcp/1514 | deny |
| BMS:B1 | hvac-b1 | radius-1 ssh | tcp/22 | deny |
| BMS:B1 | hvac-b1 | dns | udp/53 | deny |
| BMS:B1 | hvac-b1 | internet https | tcp/443 | deny |
| BMS:B1 | hvac-b1 | internet ssh | tcp/22 | deny |
| BMS:B1 | hvac-b1 | STAFF host staff-1 | tcp/22 | deny |
| BMS:B1 | hvac-b1 | MGMT host admin-ws | tcp/22 | deny |
| BMS:B1 | hvac-b1 | PHYSEC-B1 host cam-b1 | tcp/443 | deny |
| BMS:B1 | hvac-b1 | OPS host ops-1 | tcp/22 | deny |
| BMS:B1 | hvac-b1 | PHYSEC-B2 host door-b2 | tcp/443 | deny |
| BMS:B1 | hvac-b1 | HEALTH host clinic-1 | tcp/22 | deny |
| BMS:B1 | hvac-b1 | LAB host lab-1 | tcp/22 | deny |
| BMS:B1 | hvac-b1 | BMS-B3 host fridge-b3 | tcp/443 | deny |
| BMS:B1 | hvac-b1 | BMS-B3 modbus fridge-b3 | tcp/502 | deny |
| BMS:B1 | hvac-b1 | PHYSEC-B3 host door-b3 | tcp/443 | deny |
| BMS:B3 | fridge-b3 | campus-ops https | tcp/443 | allow |
| BMS:B3 | fridge-b3 | db postgres | tcp/5432 | deny |
| BMS:B3 | fridge-b3 | wazuh agent port | tcp/1514 | deny |
| BMS:B3 | fridge-b3 | radius-1 ssh | tcp/22 | deny |
| BMS:B3 | fridge-b3 | dns | udp/53 | deny |
| BMS:B3 | fridge-b3 | internet https | tcp/443 | deny |
| BMS:B3 | fridge-b3 | internet ssh | tcp/22 | deny |
| BMS:B3 | fridge-b3 | STAFF host staff-1 | tcp/22 | deny |
| BMS:B3 | fridge-b3 | MGMT host admin-ws | tcp/22 | deny |
| BMS:B3 | fridge-b3 | PHYSEC-B1 host cam-b1 | tcp/443 | deny |
| BMS:B3 | fridge-b3 | BMS-B1 host hvac-b1 | tcp/443 | deny |
| BMS:B3 | fridge-b3 | BMS-B1 modbus hvac-b1 | tcp/502 | deny |
| BMS:B3 | fridge-b3 | OPS host ops-1 | tcp/22 | deny |
| BMS:B3 | fridge-b3 | PHYSEC-B2 host door-b2 | tcp/443 | deny |
| BMS:B3 | fridge-b3 | HEALTH host clinic-1 | tcp/22 | deny |
| BMS:B3 | fridge-b3 | LAB host lab-1 | tcp/22 | deny |
| BMS:B3 | fridge-b3 | PHYSEC-B3 host door-b3 | tcp/443 | deny |
| GUEST:B1 | guest-1 | campus-ops https | tcp/443 | deny |
| GUEST:B1 | guest-1 | db postgres | tcp/5432 | deny |
| GUEST:B1 | guest-1 | wazuh agent port | tcp/1514 | deny |
| GUEST:B1 | guest-1 | radius-1 ssh | tcp/22 | deny |
| GUEST:B1 | guest-1 | dns | udp/53 | deny |
| GUEST:B1 | guest-1 | internet https | tcp/443 | allow |
| GUEST:B1 | guest-1 | internet ssh | tcp/22 | deny |
| GUEST:B1 | guest-1 | STAFF host staff-1 | tcp/22 | deny |
| GUEST:B1 | guest-1 | MGMT host admin-ws | tcp/22 | deny |
| GUEST:B1 | guest-1 | PHYSEC-B1 host cam-b1 | tcp/443 | deny |
| GUEST:B1 | guest-1 | BMS-B1 host hvac-b1 | tcp/443 | deny |
| GUEST:B1 | guest-1 | BMS-B1 modbus hvac-b1 | tcp/502 | deny |
| GUEST:B1 | guest-1 | OPS host ops-1 | tcp/22 | deny |
| GUEST:B1 | guest-1 | PHYSEC-B2 host door-b2 | tcp/443 | deny |
| GUEST:B1 | guest-1 | HEALTH host clinic-1 | tcp/22 | deny |
| GUEST:B1 | guest-1 | LAB host lab-1 | tcp/22 | deny |
| GUEST:B1 | guest-1 | BMS-B3 host fridge-b3 | tcp/443 | deny |
| GUEST:B1 | guest-1 | BMS-B3 modbus fridge-b3 | tcp/502 | deny |
| GUEST:B1 | guest-1 | PHYSEC-B3 host door-b3 | tcp/443 | deny |
| HEALTH:B3 | clinic-1 | campus-ops https | tcp/443 | allow |
| HEALTH:B3 | clinic-1 | db postgres | tcp/5432 | deny |
| HEALTH:B3 | clinic-1 | wazuh agent port | tcp/1514 | deny |
| HEALTH:B3 | clinic-1 | radius-1 ssh | tcp/22 | deny |
| HEALTH:B3 | clinic-1 | dns | udp/53 | allow |
| HEALTH:B3 | clinic-1 | internet https | tcp/443 | allow |
| HEALTH:B3 | clinic-1 | internet ssh | tcp/22 | deny |
| HEALTH:B3 | clinic-1 | STAFF host staff-1 | tcp/22 | deny |
| HEALTH:B3 | clinic-1 | MGMT host admin-ws | tcp/22 | deny |
| HEALTH:B3 | clinic-1 | PHYSEC-B1 host cam-b1 | tcp/443 | deny |
| HEALTH:B3 | clinic-1 | BMS-B1 host hvac-b1 | tcp/443 | deny |
| HEALTH:B3 | clinic-1 | BMS-B1 modbus hvac-b1 | tcp/502 | deny |
| HEALTH:B3 | clinic-1 | OPS host ops-1 | tcp/22 | deny |
| HEALTH:B3 | clinic-1 | PHYSEC-B2 host door-b2 | tcp/443 | deny |
| HEALTH:B3 | clinic-1 | LAB host lab-1 | tcp/22 | deny |
| HEALTH:B3 | clinic-1 | BMS-B3 host fridge-b3 | tcp/443 | deny |
| HEALTH:B3 | clinic-1 | BMS-B3 modbus fridge-b3 | tcp/502 | deny |
| HEALTH:B3 | clinic-1 | PHYSEC-B3 host door-b3 | tcp/443 | deny |
| LAB:B3 | lab-1 | campus-ops https | tcp/443 | allow |
| LAB:B3 | lab-1 | db postgres | tcp/5432 | deny |
| LAB:B3 | lab-1 | wazuh agent port | tcp/1514 | deny |
| LAB:B3 | lab-1 | radius-1 ssh | tcp/22 | deny |
| LAB:B3 | lab-1 | dns | udp/53 | allow |
| LAB:B3 | lab-1 | internet https | tcp/443 | allow |
| LAB:B3 | lab-1 | internet ssh | tcp/22 | deny |
| LAB:B3 | lab-1 | STAFF host staff-1 | tcp/22 | deny |
| LAB:B3 | lab-1 | MGMT host admin-ws | tcp/22 | deny |
| LAB:B3 | lab-1 | PHYSEC-B1 host cam-b1 | tcp/443 | deny |
| LAB:B3 | lab-1 | BMS-B1 host hvac-b1 | tcp/443 | deny |
| LAB:B3 | lab-1 | BMS-B1 modbus hvac-b1 | tcp/502 | deny |
| LAB:B3 | lab-1 | OPS host ops-1 | tcp/22 | deny |
| LAB:B3 | lab-1 | PHYSEC-B2 host door-b2 | tcp/443 | deny |
| LAB:B3 | lab-1 | HEALTH host clinic-1 | tcp/22 | deny |
| LAB:B3 | lab-1 | BMS-B3 host fridge-b3 | tcp/443 | deny |
| LAB:B3 | lab-1 | BMS-B3 modbus fridge-b3 | tcp/502 | deny |
| LAB:B3 | lab-1 | PHYSEC-B3 host door-b3 | tcp/443 | deny |
| MGMT:B1 | admin-ws | campus-ops https | tcp/443 | deny |
| MGMT:B1 | admin-ws | db postgres | tcp/5432 | deny |
| MGMT:B1 | admin-ws | wazuh agent port | tcp/1514 | deny |
| MGMT:B1 | admin-ws | radius-1 ssh | tcp/22 | deny |
| MGMT:B1 | admin-ws | dns | udp/53 | allow |
| MGMT:B1 | admin-ws | internet https | tcp/443 | deny |
| MGMT:B1 | admin-ws | internet ssh | tcp/22 | deny |
| MGMT:B1 | admin-ws | STAFF host staff-1 | tcp/22 | deny |
| MGMT:B1 | admin-ws | PHYSEC-B1 host cam-b1 | tcp/443 | deny |
| MGMT:B1 | admin-ws | BMS-B1 host hvac-b1 | tcp/443 | deny |
| MGMT:B1 | admin-ws | BMS-B1 modbus hvac-b1 | tcp/502 | deny |
| MGMT:B1 | admin-ws | OPS host ops-1 | tcp/22 | deny |
| MGMT:B1 | admin-ws | PHYSEC-B2 host door-b2 | tcp/443 | deny |
| MGMT:B1 | admin-ws | HEALTH host clinic-1 | tcp/22 | deny |
| MGMT:B1 | admin-ws | LAB host lab-1 | tcp/22 | deny |
| MGMT:B1 | admin-ws | BMS-B3 host fridge-b3 | tcp/443 | deny |
| MGMT:B1 | admin-ws | BMS-B3 modbus fridge-b3 | tcp/502 | deny |
| MGMT:B1 | admin-ws | PHYSEC-B3 host door-b3 | tcp/443 | deny |
| OPS:B2 | ops-1 | campus-ops https | tcp/443 | allow |
| OPS:B2 | ops-1 | db postgres | tcp/5432 | deny |
| OPS:B2 | ops-1 | wazuh agent port | tcp/1514 | deny |
| OPS:B2 | ops-1 | radius-1 ssh | tcp/22 | deny |
| OPS:B2 | ops-1 | dns | udp/53 | allow |
| OPS:B2 | ops-1 | internet https | tcp/443 | deny |
| OPS:B2 | ops-1 | internet ssh | tcp/22 | deny |
| OPS:B2 | ops-1 | STAFF host staff-1 | tcp/22 | deny |
| OPS:B2 | ops-1 | MGMT host admin-ws | tcp/22 | deny |
| OPS:B2 | ops-1 | PHYSEC-B1 host cam-b1 | tcp/443 | deny |
| OPS:B2 | ops-1 | BMS-B1 host hvac-b1 | tcp/443 | deny |
| OPS:B2 | ops-1 | BMS-B1 modbus hvac-b1 | tcp/502 | deny |
| OPS:B2 | ops-1 | PHYSEC-B2 host door-b2 | tcp/443 | deny |
| OPS:B2 | ops-1 | HEALTH host clinic-1 | tcp/22 | deny |
| OPS:B2 | ops-1 | LAB host lab-1 | tcp/22 | deny |
| OPS:B2 | ops-1 | BMS-B3 host fridge-b3 | tcp/443 | deny |
| OPS:B2 | ops-1 | BMS-B3 modbus fridge-b3 | tcp/502 | deny |
| OPS:B2 | ops-1 | PHYSEC-B3 host door-b3 | tcp/443 | deny |
| PHYSEC:B1 | cam-b1 | campus-ops https | tcp/443 | allow |
| PHYSEC:B1 | cam-b1 | db postgres | tcp/5432 | deny |
| PHYSEC:B1 | cam-b1 | wazuh agent port | tcp/1514 | deny |
| PHYSEC:B1 | cam-b1 | radius-1 ssh | tcp/22 | deny |
| PHYSEC:B1 | cam-b1 | dns | udp/53 | deny |
| PHYSEC:B1 | cam-b1 | internet https | tcp/443 | deny |
| PHYSEC:B1 | cam-b1 | internet ssh | tcp/22 | deny |
| PHYSEC:B1 | cam-b1 | STAFF host staff-1 | tcp/22 | deny |
| PHYSEC:B1 | cam-b1 | MGMT host admin-ws | tcp/22 | deny |
| PHYSEC:B1 | cam-b1 | BMS-B1 host hvac-b1 | tcp/443 | deny |
| PHYSEC:B1 | cam-b1 | BMS-B1 modbus hvac-b1 | tcp/502 | deny |
| PHYSEC:B1 | cam-b1 | OPS host ops-1 | tcp/22 | deny |
| PHYSEC:B1 | cam-b1 | PHYSEC-B2 host door-b2 | tcp/443 | deny |
| PHYSEC:B1 | cam-b1 | HEALTH host clinic-1 | tcp/22 | deny |
| PHYSEC:B1 | cam-b1 | LAB host lab-1 | tcp/22 | deny |
| PHYSEC:B1 | cam-b1 | BMS-B3 host fridge-b3 | tcp/443 | deny |
| PHYSEC:B1 | cam-b1 | BMS-B3 modbus fridge-b3 | tcp/502 | deny |
| PHYSEC:B1 | cam-b1 | PHYSEC-B3 host door-b3 | tcp/443 | deny |
| PHYSEC:B2 | door-b2 | campus-ops https | tcp/443 | allow |
| PHYSEC:B2 | door-b2 | db postgres | tcp/5432 | deny |
| PHYSEC:B2 | door-b2 | wazuh agent port | tcp/1514 | deny |
| PHYSEC:B2 | door-b2 | radius-1 ssh | tcp/22 | deny |
| PHYSEC:B2 | door-b2 | dns | udp/53 | deny |
| PHYSEC:B2 | door-b2 | internet https | tcp/443 | deny |
| PHYSEC:B2 | door-b2 | internet ssh | tcp/22 | deny |
| PHYSEC:B2 | door-b2 | STAFF host staff-1 | tcp/22 | deny |
| PHYSEC:B2 | door-b2 | MGMT host admin-ws | tcp/22 | deny |
| PHYSEC:B2 | door-b2 | PHYSEC-B1 host cam-b1 | tcp/443 | deny |
| PHYSEC:B2 | door-b2 | BMS-B1 host hvac-b1 | tcp/443 | deny |
| PHYSEC:B2 | door-b2 | BMS-B1 modbus hvac-b1 | tcp/502 | deny |
| PHYSEC:B2 | door-b2 | OPS host ops-1 | tcp/22 | deny |
| PHYSEC:B2 | door-b2 | HEALTH host clinic-1 | tcp/22 | deny |
| PHYSEC:B2 | door-b2 | LAB host lab-1 | tcp/22 | deny |
| PHYSEC:B2 | door-b2 | BMS-B3 host fridge-b3 | tcp/443 | deny |
| PHYSEC:B2 | door-b2 | BMS-B3 modbus fridge-b3 | tcp/502 | deny |
| PHYSEC:B2 | door-b2 | PHYSEC-B3 host door-b3 | tcp/443 | deny |
| PHYSEC:B3 | door-b3 | campus-ops https | tcp/443 | allow |
| PHYSEC:B3 | door-b3 | db postgres | tcp/5432 | deny |
| PHYSEC:B3 | door-b3 | wazuh agent port | tcp/1514 | deny |
| PHYSEC:B3 | door-b3 | radius-1 ssh | tcp/22 | deny |
| PHYSEC:B3 | door-b3 | dns | udp/53 | deny |
| PHYSEC:B3 | door-b3 | internet https | tcp/443 | deny |
| PHYSEC:B3 | door-b3 | internet ssh | tcp/22 | deny |
| PHYSEC:B3 | door-b3 | STAFF host staff-1 | tcp/22 | deny |
| PHYSEC:B3 | door-b3 | MGMT host admin-ws | tcp/22 | deny |
| PHYSEC:B3 | door-b3 | PHYSEC-B1 host cam-b1 | tcp/443 | deny |
| PHYSEC:B3 | door-b3 | BMS-B1 host hvac-b1 | tcp/443 | deny |
| PHYSEC:B3 | door-b3 | BMS-B1 modbus hvac-b1 | tcp/502 | deny |
| PHYSEC:B3 | door-b3 | OPS host ops-1 | tcp/22 | deny |
| PHYSEC:B3 | door-b3 | PHYSEC-B2 host door-b2 | tcp/443 | deny |
| PHYSEC:B3 | door-b3 | HEALTH host clinic-1 | tcp/22 | deny |
| PHYSEC:B3 | door-b3 | LAB host lab-1 | tcp/22 | deny |
| PHYSEC:B3 | door-b3 | BMS-B3 host fridge-b3 | tcp/443 | deny |
| PHYSEC:B3 | door-b3 | BMS-B3 modbus fridge-b3 | tcp/502 | deny |
| QUARANTINE:B2 | rogue | campus-ops https | tcp/443 | deny |
| QUARANTINE:B2 | rogue | db postgres | tcp/5432 | deny |
| QUARANTINE:B2 | rogue | wazuh agent port | tcp/1514 | deny |
| QUARANTINE:B2 | rogue | radius-1 ssh | tcp/22 | deny |
| QUARANTINE:B2 | rogue | dns | udp/53 | deny |
| QUARANTINE:B2 | rogue | internet https | tcp/443 | deny |
| QUARANTINE:B2 | rogue | internet ssh | tcp/22 | deny |
| QUARANTINE:B2 | rogue | STAFF host staff-1 | tcp/22 | deny |
| QUARANTINE:B2 | rogue | MGMT host admin-ws | tcp/22 | deny |
| QUARANTINE:B2 | rogue | PHYSEC-B1 host cam-b1 | tcp/443 | deny |
| QUARANTINE:B2 | rogue | BMS-B1 host hvac-b1 | tcp/443 | deny |
| QUARANTINE:B2 | rogue | BMS-B1 modbus hvac-b1 | tcp/502 | deny |
| QUARANTINE:B2 | rogue | OPS host ops-1 | tcp/22 | deny |
| QUARANTINE:B2 | rogue | PHYSEC-B2 host door-b2 | tcp/443 | deny |
| QUARANTINE:B2 | rogue | HEALTH host clinic-1 | tcp/22 | deny |
| QUARANTINE:B2 | rogue | LAB host lab-1 | tcp/22 | deny |
| QUARANTINE:B2 | rogue | BMS-B3 host fridge-b3 | tcp/443 | deny |
| QUARANTINE:B2 | rogue | BMS-B3 modbus fridge-b3 | tcp/502 | deny |
| QUARANTINE:B2 | rogue | PHYSEC-B3 host door-b3 | tcp/443 | deny |
| STAFF:B1 | staff-1 | campus-ops https | tcp/443 | allow |
| STAFF:B1 | staff-1 | db postgres | tcp/5432 | deny |
| STAFF:B1 | staff-1 | wazuh agent port | tcp/1514 | deny |
| STAFF:B1 | staff-1 | radius-1 ssh | tcp/22 | deny |
| STAFF:B1 | staff-1 | dns | udp/53 | allow |
| STAFF:B1 | staff-1 | internet https | tcp/443 | allow |
| STAFF:B1 | staff-1 | internet ssh | tcp/22 | deny |
| STAFF:B1 | staff-1 | MGMT host admin-ws | tcp/22 | deny |
| STAFF:B1 | staff-1 | PHYSEC-B1 host cam-b1 | tcp/443 | deny |
| STAFF:B1 | staff-1 | BMS-B1 host hvac-b1 | tcp/443 | deny |
| STAFF:B1 | staff-1 | BMS-B1 modbus hvac-b1 | tcp/502 | deny |
| STAFF:B1 | staff-1 | OPS host ops-1 | tcp/22 | deny |
| STAFF:B1 | staff-1 | PHYSEC-B2 host door-b2 | tcp/443 | deny |
| STAFF:B1 | staff-1 | HEALTH host clinic-1 | tcp/22 | deny |
| STAFF:B1 | staff-1 | LAB host lab-1 | tcp/22 | deny |
| STAFF:B1 | staff-1 | BMS-B3 host fridge-b3 | tcp/443 | deny |
| STAFF:B1 | staff-1 | BMS-B3 modbus fridge-b3 | tcp/502 | deny |
| STAFF:B1 | staff-1 | PHYSEC-B3 host door-b3 | tcp/443 | deny |
| vpn:bms-contractor | vpn-contractor | campus-ops https | tcp/443 | deny |
| vpn:bms-contractor | vpn-contractor | db postgres | tcp/5432 | deny |
| vpn:bms-contractor | vpn-contractor | wazuh agent port | tcp/1514 | deny |
| vpn:bms-contractor | vpn-contractor | radius-1 ssh | tcp/22 | deny |
| vpn:bms-contractor | vpn-contractor | dns | udp/53 | deny |
| vpn:bms-contractor | vpn-contractor | STAFF host staff-1 | tcp/22 | deny |
| vpn:bms-contractor | vpn-contractor | MGMT host admin-ws | tcp/22 | deny |
| vpn:bms-contractor | vpn-contractor | PHYSEC-B1 host cam-b1 | tcp/443 | deny |
| vpn:bms-contractor | vpn-contractor | BMS-B1 host hvac-b1 | tcp/443 | allow |
| vpn:bms-contractor | vpn-contractor | BMS-B1 modbus hvac-b1 | tcp/502 | allow |
| vpn:bms-contractor | vpn-contractor | OPS host ops-1 | tcp/22 | deny |
| vpn:bms-contractor | vpn-contractor | PHYSEC-B2 host door-b2 | tcp/443 | deny |
| vpn:bms-contractor | vpn-contractor | HEALTH host clinic-1 | tcp/22 | deny |
| vpn:bms-contractor | vpn-contractor | LAB host lab-1 | tcp/22 | deny |
| vpn:bms-contractor | vpn-contractor | BMS-B3 host fridge-b3 | tcp/443 | allow |
| vpn:bms-contractor | vpn-contractor | BMS-B3 modbus fridge-b3 | tcp/502 | allow |
| vpn:bms-contractor | vpn-contractor | PHYSEC-B3 host door-b3 | tcp/443 | deny |
| vpn:netadmin | vpn-admin | campus-ops https | tcp/443 | allow |
| vpn:netadmin | vpn-admin | db postgres | tcp/5432 | deny |
| vpn:netadmin | vpn-admin | wazuh agent port | tcp/1514 | deny |
| vpn:netadmin | vpn-admin | radius-1 ssh | tcp/22 | allow |
| vpn:netadmin | vpn-admin | dns | udp/53 | deny |
| vpn:netadmin | vpn-admin | STAFF host staff-1 | tcp/22 | deny |
| vpn:netadmin | vpn-admin | MGMT host admin-ws | tcp/22 | allow |
| vpn:netadmin | vpn-admin | PHYSEC-B1 host cam-b1 | tcp/443 | deny |
| vpn:netadmin | vpn-admin | BMS-B1 host hvac-b1 | tcp/443 | deny |
| vpn:netadmin | vpn-admin | BMS-B1 modbus hvac-b1 | tcp/502 | deny |
| vpn:netadmin | vpn-admin | OPS host ops-1 | tcp/22 | deny |
| vpn:netadmin | vpn-admin | PHYSEC-B2 host door-b2 | tcp/443 | deny |
| vpn:netadmin | vpn-admin | HEALTH host clinic-1 | tcp/22 | deny |
| vpn:netadmin | vpn-admin | LAB host lab-1 | tcp/22 | deny |
| vpn:netadmin | vpn-admin | BMS-B3 host fridge-b3 | tcp/443 | deny |
| vpn:netadmin | vpn-admin | BMS-B3 modbus fridge-b3 | tcp/502 | deny |
| vpn:netadmin | vpn-admin | PHYSEC-B3 host door-b3 | tcp/443 | deny |
| vpn:remote-staff | vpn-staff | campus-ops https | tcp/443 | allow |
| vpn:remote-staff | vpn-staff | db postgres | tcp/5432 | deny |
| vpn:remote-staff | vpn-staff | wazuh agent port | tcp/1514 | deny |
| vpn:remote-staff | vpn-staff | radius-1 ssh | tcp/22 | deny |
| vpn:remote-staff | vpn-staff | dns | udp/53 | allow |
| vpn:remote-staff | vpn-staff | STAFF host staff-1 | tcp/22 | deny |
| vpn:remote-staff | vpn-staff | MGMT host admin-ws | tcp/22 | deny |
| vpn:remote-staff | vpn-staff | PHYSEC-B1 host cam-b1 | tcp/443 | deny |
| vpn:remote-staff | vpn-staff | BMS-B1 host hvac-b1 | tcp/443 | deny |
| vpn:remote-staff | vpn-staff | BMS-B1 modbus hvac-b1 | tcp/502 | deny |
| vpn:remote-staff | vpn-staff | OPS host ops-1 | tcp/22 | deny |
| vpn:remote-staff | vpn-staff | PHYSEC-B2 host door-b2 | tcp/443 | deny |
| vpn:remote-staff | vpn-staff | HEALTH host clinic-1 | tcp/22 | deny |
| vpn:remote-staff | vpn-staff | LAB host lab-1 | tcp/22 | deny |
| vpn:remote-staff | vpn-staff | BMS-B3 host fridge-b3 | tcp/443 | deny |
| vpn:remote-staff | vpn-staff | BMS-B3 modbus fridge-b3 | tcp/502 | deny |
| vpn:remote-staff | vpn-staff | PHYSEC-B3 host door-b3 | tcp/443 | deny |
