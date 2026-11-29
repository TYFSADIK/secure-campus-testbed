# Build on Proxmox

**Status: written from the rehearsal, not yet run on Proxmox.** The topology, the Ansible roles and
every configuration are the ones the rehearsal runs; what is new here is how the nodes are created
and reached. Expect first-run fixes.

## What you need

* Proxmox VE 8 on an x86-64 host with 12 GB of RAM free for the lab (30 containers: most use 256 MB,
  the cores, Wazuh, campus-ops and the database use up to 1.5 GB).
* The Debian 12 LXC template (`pveam download local debian-12-standard_12.7-1_amd64.tar.zst`).
* This repository on a workstation with Python 3.11+ and SSH access to the host as root.

## Steps

```bash
# on the workstation
./tools/pki.sh && .venv/bin/python tools/render.py          # renders build/ (topology, configs)
scp -r build proxmox images root@pve:/root/kestrel-point/

# on the Proxmox host
cd /root/kestrel-point
./proxmox/create-lab.sh plan       # 41 bridges (one per lab link) and 30 containers
./proxmox/create-lab.sh apply
./proxmox/bootstrap.sh             # packages, via a temporary NIC that is removed afterwards

# on the workstation
KP_TARGET=proxmox KP_PVE_HOST=pve .venv/bin/python tools/render.py
.venv/bin/ansible-galaxy collection install -p ansible/collections community.general
ANSIBLE_CONFIG=ansible.cfg .venv/bin/ansible-playbook ansible/site.yml
```

Then run the same scenarios: the test harness uses `docker exec`; on Proxmox set
`KP_EXEC="ssh root@pve pct exec"` (see `tests/rehearsal/lab.py`) and map node names to VMIDs with
`./proxmox/create-lab.sh plan`.

## Why containers, and why one bridge per link

Each lab link is its own host bridge with nothing else on it, so a container's interfaces are wired
exactly like the rehearsal's veth pairs: there is no shared management network that could carry
traffic around the cores. The bridges forward 802.1X frames (`group_fwd_mask 8`) and run no STP of
their own, so the lab's STP and EAPOL pass straight through.

The switches and cores need VLAN-aware bridges, nftables and WireGuard inside the container, so they
are privileged. Everything stays on the isolated bridges; only `bootstrap.sh` adds a temporary NIC on
`vmbr0` to install packages.

## OPNsense instead of the Linux cores

`build/opnsense/config.xml` is the same campus for an OPNsense CARP pair: VLAN interfaces on one
trunk, a CARP virtual address per gateway, DHCP per VLAN with failover, the firewall rules from the
same policy list, and pfsync. To use it, create two OPNsense VMs in place of `core-a` and `core-b`
(vtnet0 WAN, vtnet1 a trunk carrying the building links, vtnet2 the pfsync link), import the
sections from the file, then enable Suricata in OPNsense's IDS settings on the trunk. The Linux
cores' extras (the Wazuh active response, the drift check) are then replaced by OPNsense's own
alias API and configuration history. This path has not been tested.

## Wazuh in full

The rehearsal runs the Wazuh manager only. On Proxmox add the Wazuh indexer and dashboard (a VM with
8 GB, following Wazuh's own installation assistant) and point the manager at it; the campus rules and
the campus-ops integration stay as they are.
