#!/usr/bin/env bash
# Port table of every access switch in the rehearsal: VLAN, method, user, MAC.
for s in sw-b1 sw-b2 sw-b3; do
  docker exec "kp-$s" python3 -c '
import json
d = json.load(open("/run/nac/state.json"))
for p, v in d["ports"].items():
    print("%-6s %-4s vlan=%-4s %-7s %-11s %s" % (d["switch"], p, v["vlan"], v["method"], v["user"] or "", v["mac"] or ""))
'
done
