#!/usr/bin/env bash
# Lab PKI: one campus CA, a RADIUS server certificate (802.1X clients check it) and a
# campus-ops certificate. Created once in .secrets/pki; never committed.
set -euo pipefail
D="$(cd "$(dirname "$0")/.." && pwd)/.secrets/pki"
mkdir -p "$D"; cd "$D"
if [ ! -f ca.key ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
    -subj "/O=Kestrel Point Lab/CN=Kestrel Point Lab CA" -keyout ca.key -out ca.crt 2>/dev/null
fi
issue() { # name cn san
  [ -f "$1.crt" ] && return 0
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/O=Kestrel Point Lab/CN=$2" \
    -keyout "$1.key" -out "$1.csr" 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n' "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 825 -extfile "$1.ext" -out "$1.crt" 2>/dev/null
  rm -f "$1.csr" "$1.ext"
}
issue radius radius.kp.campus.test "DNS:radius.kp.campus.test"
issue campus-ops campus-ops.kp.campus.test "DNS:campus-ops.kp.campus.test,IP:10.60.100.10"
issue backup backup.kp.campus.test "DNS:backup.kp.campus.test,IP:10.60.100.21"
[ -f dh.pem ] || openssl dhparam -out dh.pem 2048 2>/dev/null
chmod 600 ./*.key
echo "pki ready in $D"
