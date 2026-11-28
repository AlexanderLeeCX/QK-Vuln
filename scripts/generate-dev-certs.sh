#!/bin/bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
dir="$root/data/certs"
mkdir -p "$dir"
chmod 700 "$dir"
if [ ! -f "$dir/target.crt" ] || [ ! -f "$dir/target.key" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout "$dir/target.key" -out "$dir/target.crt" \
    -subj '/CN=nginx.qk.test' -addext 'subjectAltName=DNS:nginx.qk.test,IP:172.30.0.10' >/dev/null 2>&1
  chmod 600 "$dir/target.key"
fi
if [ -f "$dir/ca.crt" ] && [ -f "$dir/server.crt" ] && [ -f "$dir/server.key" ] && [ -f "$dir/worker.crt" ] && [ -f "$dir/worker.key" ]; then
  exit 0
fi
openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -keyout "$dir/ca.key" -out "$dir/ca.crt" -subj '/CN=QK-Vuln Development CA' >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$dir/server.key" -out "$dir/server.csr" -subj '/CN=qk-server' >/dev/null 2>&1
printf 'subjectAltName=DNS:localhost,DNS:qk-server,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >"$dir/server.ext"
openssl x509 -req -in "$dir/server.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial -days 365 -out "$dir/server.crt" -extfile "$dir/server.ext" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$dir/worker.key" -out "$dir/worker.csr" -subj '/CN=worker-local' >/dev/null 2>&1
printf 'extendedKeyUsage=clientAuth\n' >"$dir/worker.ext"
openssl x509 -req -in "$dir/worker.csr" -CA "$dir/ca.crt" -CAkey "$dir/ca.key" -CAcreateserial -days 365 -out "$dir/worker.crt" -extfile "$dir/worker.ext" >/dev/null 2>&1
chmod 600 "$dir"/*.key
rm -f "$dir"/*.csr "$dir"/*.ext "$dir/ca.srl"
