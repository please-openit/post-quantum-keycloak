#!/usr/bin/env bash
# Test PKI for the TLS part of the stack: an ECDSA P-384 CA and a server certificate for localhost, keycloak and
# envoy. The certificates stay classical on purpose: the JDK 25 and BoringSSL TLS stacks do not negotiate ML-DSA
# signatures yet; the post-quantum part of TLS 1.3 here is the hybrid key exchange. Test-only material.
set -euo pipefail
out="$(cd "$(dirname "$0")" && pwd)/out"
[ -f "$out/server.pem" ] && [ "${FORCE:-0}" != 1 ] && exit 0
mkdir -p "$out"
openssl=${OPENSSL:-openssl}
"$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 30 -subj "/CN=keycloak-pqc test CA" \
  -keyout "$out/ca-key.pem" -out "$out/ca.pem" -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
"$openssl" req -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -subj "/CN=localhost" \
  -keyout "$out/server-key.pem" -out "$out/server.csr" 2>/dev/null
"$openssl" x509 -req -in "$out/server.csr" -CA "$out/ca.pem" -CAkey "$out/ca-key.pem" -CAcreateserial -days 30 \
  -extfile <(printf 'subjectAltName=DNS:localhost,DNS:keycloak,DNS:envoy,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n') \
  -out "$out/server.pem" 2>/dev/null
# Keycloak (uid 1000) and Envoy (uid 101) read the key from a bind mount.
chmod 644 "$out"/*.pem
rm -f "$out/server.csr" "$out/ca.srl"
echo "test certificates written to $out"
