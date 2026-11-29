#!/usr/bin/env bash
# Install inside every Kestrel Point container what the rehearsal image has
# (images/node/Dockerfile), using pct exec. Run on the Proxmox host.
# The Wazuh container gets the manager package instead of the agent.
# Lab containers have no internet: a temporary NIC (net9 on vmbr0, DHCP) is added for
# the install and removed afterwards, so the finished lab has no path around the cores.
set -euo pipefail
VMID_BASE=${VMID_BASE:-6000}
HERE="$(cd "$(dirname "$0")/.." && pwd)"
PKGS=$(sed -n '/apt-get install -y --no-install-recommends \\$/,/^ &&/p' "$HERE/images/node/Dockerfile" | grep -v 'apt-get\|&&' | tr -d '\\')
for conf in /etc/pve/lxc/*.conf; do
  id=$(basename "$conf" .conf); [ "$id" -ge "$VMID_BASE" ] || continue
  name=$(pct config "$id" | awk '/^hostname/{print $2}'); [[ $name == kp-* ]] || continue
  echo "== $name"
  pct set "$id" --net9 name=setup0,bridge=${SETUP_BRIDGE:-vmbr0},ip=dhcp
  pct start "$id" 2>/dev/null || pct reboot "$id"
  sleep 5
  pct exec "$id" -- bash -c "echo 'deb http://deb.debian.org/debian bookworm-backports main' > /etc/apt/sources.list.d/bp.list
    apt-get update -q && apt-get install -yq -t bookworm-backports suricata && apt-get install -yq $PKGS
    curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
    echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' > /etc/apt/sources.list.d/wazuh.list
    apt-get update -q
    if [ $name = kp-wazuh ]; then apt-get install -yq wazuh-manager=4.12.0-1; else apt-get install -yq wazuh-agent=4.12.0-1; fi
    python3 -m venv /opt/venv && /opt/venv/bin/pip install -q fastapi==0.115.6 uvicorn==0.34.0 'psycopg[binary]==3.2.3' pyyaml==6.0.2 httpx==0.28.1
    systemctl enable --now supervisor"
  pct set "$id" --delete net9
  pct reboot "$id"
done
