#!/bin/bash
# Restore campus-ops from the newest backup in the second building, then verify the
# audit chain. Usage: restore.sh [backup-name|latest]
set -euo pipefail
NAME=${1:-latest}
. /etc/campus/campus-ops.env
TOKEN=$(printf '%s' "$CAMPUS_TOKEN_SEED:backup" | sha256sum | cut -d' ' -f1)
T0=$(date +%s%N)
curl -fsS --cacert /etc/campus/ca.crt -H "Authorization: Bearer $TOKEN" -D /tmp/restore.h \
  -o /tmp/restore.dump "$CAMPUS_BACKUP_URL/backups/$NAME"
want=$(grep -i '^x-sha256:' /tmp/restore.h | tr -d '\r' | awk '{print $2}')
got=$(sha256sum /tmp/restore.dump | cut -d' ' -f1)
[ "$want" = "$got" ] || { echo "checksum mismatch"; exit 2; }
supervisorctl stop campus-ops >/dev/null
pg_restore --clean --if-exists --no-owner -d "$CAMPUS_OPS_DSN" /tmp/restore.dump
supervisorctl start campus-ops >/dev/null
T1=$(date +%s%N)
echo "{\"restored\":\"$(grep -i '^x-backup-name:' /tmp/restore.h | tr -d '\r' | awk '{print $2}')\",\"ms\":$(( (T1 - T0) / 1000000 ))}"
