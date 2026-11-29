# Local rehearsal

The whole campus on one machine: 30 containers wired by containerlab, configured by the same Ansible
roles as the Proxmox build. It is how every number in this repository was measured.

## Needs

* Docker with about 5 GB of memory for its VM (Colima: `colima start --cpu 4 --memory 5`), on
  arm64 or x86-64. Tested on an Apple M2 with 8 GB under Colima.
* Python 3.11 or later.
* About 6 GB of disk for the two images.

## Run

```bash
./local/rehearse.sh up       # about 15 minutes the first time (images), 4 minutes after
./local/rehearse.sh test     # every scenario, about 25 minutes; results/run-N/
./local/rehearse.sh test nac segmentation   # some scenarios
./local/rehearse.sh down
```

`up` does, in order: create `.secrets/` (lab passwords, WireGuard keys, a campus CA), render
`build/` from `campus/`, build `campus-node` (every machine) and `campus-wazuh` (the manager, built
from Wazuh's own packages because the official image is amd64 only), deploy the topology with
containerlab, then run `ansible/site.yml` over the Docker connection.

After `up`, 802.1X and MAB settle within about a minute: `./tools/nac-status.sh` shows every port.

## Looking around

```bash
docker exec -it kp-staff-1 bash                 # a workstation in STAFF
./tools/nac-status.sh                           # every access port
docker exec kp-core-a nft list ruleset          # the firewall
docker exec kp-core-a cat /var/log/suricata/eve.json | tail
docker exec kp-wazuh jq -c '.rule | [.id,.level,.description]' /var/ossec/logs/alerts/alerts.json | tail
docker exec kp-door-b2 curl -s -XPOST localhost:8080/swipe -d '{"zone":"B2-SECURE","badge":"0453"}'
```

## Scenarios

| Name | What it does |
| --- | --- |
| `nac` | VLAN of every port; reserved addresses; wrong password; disabled account; the VLAN following a user to another port; MAC cloning on the same switch and from another switch; RADIUS failover; both RADIUS servers down; BPDU guard |
| `segmentation` | the 267-probe matrix from `build/expected-matrix.json`, port isolation, drop logging |
| `vpn` | handshakes, the contractor's Modbus access and its alert, the contractor's limits |
| `ids` | a door controller scanning servers (to quarantine and incident, timed); the door working from its cache while quarantined; a blocked-domain lookup; password guessing |
| `physical` | door decisions, two-person rule, contractor hours, forced and held doors, repeated denials, badge suspension, campus-ops down while badges are used |
| `facilities` | fridge and boiler limits, a silent device, mains loss with a failed generator, the work-order lifecycle with role checks, inspections, audit tampering |
| `recovery` | core-a power loss and return, a cut uplink, a flushed firewall restored by Ansible, the database dropped and restored, the SIEM down for 60 s; all measured by probes inside endpoints every 0.2 s |
| `ansible` | a second full Ansible run must change nothing |
