#!/usr/bin/env bash
# Build the Kestrel Point campus on one Proxmox VE 8 host, from the same topology the
# rehearsal uses (build/clab/campus.clab.yml). Run on the Proxmox host as root:
#
#   ./proxmox/create-lab.sh plan      print what will be created
#   ./proxmox/create-lab.sh apply     create bridges and containers
#   ./proxmox/create-lab.sh destroy   remove them
#
# Every lab link becomes its own Linux bridge (kp000, kp001, ...) with no host address,
# so each container NIC is wired exactly like the rehearsal's veth pairs and nothing
# else can reach the lab. 802.1X frames need group_fwd_mask 8 on those bridges.
# Nodes are privileged LXC containers (Debian 12) because the switches and cores need
# bridges, VLANs, nftables and WireGuard. Ansible reaches them with pct over SSH to the
# host (community.general.proxmox_pct_remote), never over the lab network.
#
# Status: written from the rehearsal; not yet run on Proxmox. See docs/02-proxmox.md.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
TOPO=${TOPO:-$HERE/build/clab/campus.clab.yml}
TEMPLATE=${TEMPLATE:-local:vztmpl/debian-12-standard_12.7-1_amd64.tar.zst}
STORAGE=${STORAGE:-local-lvm}
VMID_BASE=${VMID_BASE:-6000}
MEM=${MEM:-256}; MEM_BIG=${MEM_BIG:-1536}

plan() {
  python3 - "$TOPO" "$VMID_BASE" <<'PY'
import sys, yaml
topo = yaml.safe_load(open(sys.argv[1]))["topology"]
base = int(sys.argv[2])
nodes = list(topo["nodes"])
nics = {n: [] for n in nodes}
for i, l in enumerate(topo["links"]):
    br = f"kp{i:03d}"
    print(f"bridge {br}")
    for e in l["endpoints"]:
        nics[e["node"]].append((e["interface"], br, e.get("mac")))
for i, n in enumerate(nodes):
    big = n in ("wazuh", "campus-ops", "db", "core-a", "core-b")
    nets = " ".join(f"{name},{br},{mac or ''}" for name, br, mac in nics[n])
    print(f"ct {base + i} {n} {'big' if big else 'small'} {nets}")
PY
}

apply() {
  plan | while read -r kind a b c rest; do
    case $kind in
      bridge)
        if ! ip link show "$a" >/dev/null 2>&1; then
          cat >> /etc/network/interfaces.d/kestrel-point <<NET
auto $a
iface $a inet manual
	bridge-ports none
	bridge-stp off
	bridge-fd 0
	post-up echo 8 > /sys/class/net/$a/bridge/group_fwd_mask
NET
        fi ;;
      ct)
        vmid=$a; name=$b; size=$c
        pct status "$vmid" >/dev/null 2>&1 && continue
        args=(--hostname "kp-$name" --unprivileged 0 --features nesting=1 --ostype debian
              --memory $([ "$size" = big ] && echo "$MEM_BIG" || echo "$MEM") --cores 1
              --rootfs "$STORAGE:4" --onboot 1)
        n=0
        for nic in $rest; do
          IFS=, read -r ifname br mac <<<"$nic"
          args+=(--net$n "name=$ifname,bridge=$br${mac:+,hwaddr=$mac}")
          n=$((n + 1))
        done
        pct create "$vmid" "$TEMPLATE" "${args[@]}"
        # bridges, VLANs, nftables and WireGuard inside the container
        printf 'lxc.apparmor.profile: unconfined\nlxc.cgroup2.devices.allow: a\nlxc.cap.drop:\n' >> "/etc/pve/lxc/$vmid.conf"
        ;;
    esac
  done
  ifreload -a
  echo "Containers created. Next: ./proxmox/bootstrap.sh, then the Ansible run in docs/02-proxmox.md."
}

destroy() {
  plan | awk '$1=="ct"{print $2}' | while read -r id; do pct stop "$id" 2>/dev/null || true; pct destroy "$id" 2>/dev/null || true; done
  rm -f /etc/network/interfaces.d/kestrel-point && ifreload -a
}

case "${1:-plan}" in plan) plan ;; apply) apply ;; destroy) destroy ;; *) sed -n '2,8p' "$0" ;; esac
