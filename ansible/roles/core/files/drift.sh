#!/bin/bash
# Compare the live firewall with the one Ansible loaded. Set elements (the Wazuh
# quarantine), counters and rule handles are ignored; everything else must match.
#   drift.sh           -> prints OK, DRIFT or MISSING
#   drift.sh --record  -> store the live ruleset's fingerprint as the expected one
F=/etc/campus/nft.expected.sha256
live=$(nft -j list ruleset 2>/dev/null | jq -c 'walk(if type == "object" then del(.handle, .counter, .elem, .packets, .bytes) else . end)' | sha256sum | cut -d' ' -f1)
if [ "$1" = "--record" ]; then echo "$live" > "$F"; echo recorded; exit 0; fi
[ -s "$F" ] || { echo MISSING; exit 0; }
[ "$live" = "$(cat "$F")" ] && echo OK || echo DRIFT
