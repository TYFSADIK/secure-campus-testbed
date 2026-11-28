#!/usr/bin/env bash
# Kestrel Point rehearsal: the whole campus on one machine with Docker and containerlab.
#
#   ./local/rehearse.sh up        render, build images, deploy the topology, run Ansible
#   ./local/rehearse.sh test      run every scenario and write results/<run>/
#   ./local/rehearse.sh ansible   re-run Ansible only (e.g. after editing campus.yaml)
#   ./local/rehearse.sh down      destroy the lab
#
# Needs Docker (Colima or Docker Desktop with about 5 GB of memory) and Python 3.11+.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
CLAB_IMAGE=ghcr.io/srl-labs/clab:0.68.0
PY=$ROOT/.venv/bin/python

venv() {
  [ -x "$PY" ] || { python3 -m venv .venv; .venv/bin/pip install -q -r requirements-dev.txt; }
  [ -d ansible/collections/ansible_collections/community/docker ] || \
    .venv/bin/ansible-galaxy collection install -q -p ansible/collections -r ansible/requirements.yml
}

clab() {
  docker run --rm --privileged --network host --pid host \
    -v /var/run/docker.sock:/var/run/docker.sock -v /var/run/netns:/var/run/netns \
    -v /var/lib/docker/containers:/var/lib/docker/containers \
    -v "$ROOT/build/clab:$ROOT/build/clab" -w "$ROOT/build/clab" "$CLAB_IMAGE" containerlab "$@"
}

images() {
  docker image inspect campus-node:dev >/dev/null 2>&1 || docker build -t campus-node:dev images/node
  docker image inspect campus-wazuh:dev >/dev/null 2>&1 || docker build -t campus-wazuh:dev images/wazuh
}

ansible_run() {
  ANSIBLE_CONFIG=$ROOT/ansible.cfg .venv/bin/ansible-playbook ansible/site.yml "$@"
}

case "${1:-}" in
  up)
    venv; ./tools/pki.sh >/dev/null; $PY tools/render.py; images
    clab deploy -t campus.clab.yml --reconfigure
    ansible_run
    ;;
  ansible) shift; venv; $PY tools/render.py; ansible_run "$@" ;;
  test) shift; $PY tests/rehearsal/run.py "$@" ;;
  down) clab destroy -t campus.clab.yml --cleanup ;;
  *) sed -n '2,10p' "$0"; exit 1 ;;
esac
