# Operator guide

Everything starts from `campus/campus.yaml` and `campus/profiles.yaml`. Change the file, review the
diff, then run `./local/rehearse.sh ansible` (rehearsal) or the Proxmox Ansible run. The renderer
refuses a campus with errors (an unknown zone, an address outside its VLAN, a policy naming a VLAN
that does not exist).

## Day-to-day changes

| Task | Change | Effect |
| --- | --- | --- |
| New member of staff | add them under `people:` with a department, roles, badge and zones | RADIUS user (their VLAN), campus-ops roles, door clearance; a password is generated in `.secrets/` |
| Someone leaves | `status: disabled` | RADIUS rejects them, doors deny the badge (and raise an incident if it is used) |
| Lost badge, now | campus-ops `POST /api/people/<uid>/suspend` as a security officer | doors refuse it within one sync, at most 10 s (1.1 s in the final run) |
| New device | add it under `devices:` in profiles.yaml and connect it in `switches:` | MAB entry bound to that port, VLAN from its role, asset in campus-ops |
| Open a flow | add a line under `policy:` | nftables on both cores; the expected matrix and the policy doc update too |
| New VPN user | add a peer in `vpn.peers` | key generated, firewall group by address range |
| New kind of building | add a profile with inspections and limits; point zones at it | inspections are scheduled and readings checked against the new limits |

## Watching

* **Dashboard**: `https://campus-ops.kp.campus.test/dashboard?token=<viewer token>` (zones, work
  orders, incidents, door events, audit chain, last backup).
* **Ports**: `./tools/nac-status.sh` lists every access port with VLAN, method, user and MAC.
* **SIEM**: `docker exec kp-wazuh jq . /var/ossec/logs/alerts/alerts.json` (the Proxmox build adds the
  Wazuh indexer and dashboard).
* **Firewall**: drops are JSON in `/var/log/campus/firewall.json` on each core; quarantines in
  `/var/log/campus/quarantine.log`.

## When something is blocked

An address quarantined by Wazuh stays blocked for 10 minutes on both cores. To release it early after
checking the device: `kp-release <ip>` on each core. Repeats of the same alert will not block it
again until Wazuh's own timer ends; a different alert will.

## Recovering

| Failure | What happens | What to do |
| --- | --- | --- |
| A core fails | the other takes every gateway and STP moves the uplinks | bring it back; it takes over again after 15 s |
| An uplink fails | STP moves the building to the other core | repair the link |
| A RADIUS server fails | switches use the other one | restart it |
| Both RADIUS servers fail | logged-in users stay connected, new logins are refused | restore one |
| Firewall changed by hand or wiped | `/opt/campus/drift.sh` on the core says DRIFT | re-run Ansible for the cores |
| campus-ops database lost | API errors; doors keep working from their cache | `/opt/campus/restore.sh latest` on campus-ops |
| campus-ops down | doors decide locally and queue events | start it; queues drain by themselves |
| Wazuh down | agents buffer their events | start it; syslog sent meanwhile is lost |
