#!/usr/bin/env bash
set -euo pipefail

simulator=$1
files=$2
if [[ ! $simulator =~ ^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$ ]]; then
  echo "Expected a disposable simulator UUID" >&2
  exit 2
fi
umask 077
mkdir -p "$files"
cat > "$files/root.conf" <<'EOF'
[req]
prompt = no
distinguished_name = root
x509_extensions = ca

[root]
CN = openPass Safari simulator fixture root

[ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
EOF
cat > "$files/server.ext" <<'EOF'
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1
EOF
openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 -config "$files/root.conf" \
  -keyout "$files/root.key" -out "$files/root.pem" > "$files/tls.log" 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj '/CN=127.0.0.1' \
  -keyout "$files/server.key" -out "$files/server.csr" >> "$files/tls.log" 2>&1
openssl x509 -req -in "$files/server.csr" -CA "$files/root.pem" -CAkey "$files/root.key" \
  -CAcreateserial -sha256 -days 1 -extfile "$files/server.ext" \
  -out "$files/server.pem" >> "$files/tls.log" 2>&1
openssl x509 -in "$files/root.pem" -outform der -out "$files/root.cer"
xcrun simctl keychain "$simulator" add-root-cert "$files/root.cer"
