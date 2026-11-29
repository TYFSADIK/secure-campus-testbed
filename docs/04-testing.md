# Testing and results

Every number here comes from `./local/rehearse.sh test` on the rehearsal (30 containers, Colima on an
Apple M2 with 5 GB), run after a clean `down` and `up`. The final results are in `results/run-2/` (run 1, on the freshly rebuilt lab, found the WireGuard
failback fault below):
one JSON file per scenario with every check, its evidence and the measurements, and `summary.md`.

## Final run

| Measured | Result |
| --- | --- |
| Checks | **110 of 110** in 8 scenarios, after a clean rebuild ([results/run-2](../results/run-2/summary.md)) |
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

## What the runs found

The suite was run about 20 times while the lab was built. These are the faults it found, and what changed.
The first group are faults in the campus itself; the second are faults in the tests, kept here
because each one would have produced a misleading number.

### In the campus

| Found by | Fault | Fix |
| --- | --- | --- |
| first bring-up | FreeRADIUS could not write its JSON log; the failing `linelog` call in post-auth turned every Accept into a Reject | the log file is created for the `freerad` user before the server starts |
| first bring-up | the supplicant's action helper attached after 802.1X had finished, missed the CONNECTED event and never started DHCP | the helper reads the current state when it attaches |
| `nac` | when a MAC appeared on two ports, the agent quarantined the port that changed most recently: the real door controller, not the cloned one | the port where the MAC is already authorised keeps it |
| `nac` | (hardening) a cloned device MAC on another switch would pass MAB | MAB entries are bound to the switch port in the asset register |
| `ids` | Wazuh duplicate alerts arriving after an operator release blocked the address again at once | `kp-release` marks a release that holds until Wazuh's own timer ends |
| `ids` | two different attacks from one address were merged into one incident | the Suricata signature is part of the merge key |
| `facilities` | a device that came back stayed "offline": opening the alarm had changed its status to "alarm", which the reconnect check did not look for | any report clears an open offline alarm |
| `recovery` | **losing core-a took 38 s.** core-b sent its gratuitous ARPs while the building switches were still in STP listening and learning, so they were dropped and clients kept core-a's MAC until their ARP entries expired | keepalived repeats gratuitous ARP every 2 s while master (`vrrp_garp_master_refresh`): 9 s |
| `recovery` | the device sweep rule counted HTTPS retries to campus-ops as a SYN sweep and quarantined a healthy door controller | the rule leaves out port 443 |
| `recovery` | **VPN users did not follow a failover.** WireGuard peers move to the source address of the server's packets, and the cores answered from their own WAN addresses, so peers stuck to core-a | the cores source-NAT WireGuard traffic to the shared WAN address; the `vpn` scenario checks every peer's endpoint |
| `recovery` (failback) | with the source-NAT fix in place, failback still cut a VPN user off for 112 s: the NAT clashed with the peer's own conntrack entry and conntrack moved the source port, so the peer roamed to a port no core listens on | WireGuard is taken out of conntrack (`notrack`) and its source address is rewritten statelessly; the `vpn` scenario checks address and port, `recovery` checks the VPN is back within 60 s of failback |
| `ansible` | two roles wrote the CA file with different permissions, so every run changed it | one role owns the file |
| dashboard review | one suspended badge presented repeatedly opened six identical incidents and P1 work orders | door incidents merge repeats for 10 minutes, like SIEM incidents |
| dashboard review | doors stayed "offline" after campus-ops came back: their access-list sync did not clear the alarm | the sync clears it |

### In the tests

| Fault | Fix |
| --- | --- |
| `'changed' in 'unchanged'` is true, so Ansible reported every network script as changed | compare the whole line |
| the probe watchers killed themselves (`pkill -f` matched its own shell), and a missing log read as healthy | `[p]robe.py` pattern, `docker exec -d`, strict line parsing |
| the segmentation matrix tripped the IDS, and later probes *to* quarantined hosts failed | allowed probes from every source first, then the blocked ones; the run reports how many probers were quarantined |
| VPN-to-internet probes were counted as campus flows (the VPN is split tunnel) | left out of the matrix |
| recovery checks accepted probe results from before the failure | only probes sent after the failure count |
| the simulated power cut never "rebooted" core-a, which came back without its default route | the core runs its boot-time network script when power returns |
| a timezone-naive log time made one measurement 5 hours long | UTC with offset in every log |

## Known limits (measured)

* **802.1D STP, not RSTP**: 8 s to move a building to the standby uplink, and 8 s again when the
  primary returns. RSTP (real switches, or mstpd) takes under a second.
* **WireGuard has no session sync between cores**: after a failover each peer needs a new handshake,
  which waits for its retry timer; failback costs another one.
* **A user who failed 802.1X waits about 30 s** before a corrected login succeeds (hostapd's quiet
  period after a failure).
* **With both RADIUS servers down**, a session that is re-authenticating keeps its VLAN for about
  60 s, until hostapd's RADIUS retries give up; new logins fail closed straight away.
* **Switch and door syslog is UDP**: what is sent while Wazuh is down is lost (campus-ops keeps every
  door event, and each switch keeps its own JSON log).
