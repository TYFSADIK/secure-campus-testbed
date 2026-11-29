# Testing and results

Every number here comes from `./local/rehearse.sh test` on the rehearsal (30 containers, Colima on an
Apple M2 with 5 GB), run after a clean `down` and `up`. The raw results are in `results/run-1/`:
one JSON file per scenario with every check, its evidence and the measurements, and `summary.md`.

FINAL_RESULTS

## What the runs found

The suite was run 20 times while the lab was built. These are the faults it found, and what changed.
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
