#!/usr/bin/env bash
# Envoy Gateway demo on kind: cluster, Envoy Gateway (Helm), Keycloak PQC image, test certificate, Gateway with
# hybrid post-quantum TLS on https://localhost:10443. Requires kind, kubectl, helm and the image built by `make image`.
set -euo pipefail
cd "$(dirname "$0")"
EG_VERSION="${EG_VERSION:-v1.6.0}"
IMAGE="please-open-it/keycloak-pqc:26.8.2"

for tool in kind kubectl helm docker; do
  command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 1; }
done

kind get clusters | grep -qx keycloak-pqc || kind create cluster --config kind-config.yaml
kind load docker-image "$IMAGE" --name keycloak-pqc

helm upgrade --install eg oci://docker.io/envoyproxy/gateway-helm --version "$EG_VERSION" \
  -n envoy-gateway-system --create-namespace --wait

../compose/tls/gen-certs.sh
kubectl apply -f keycloak.yaml
kubectl -n keycloak-pqc create secret tls keycloak-tls \
  --cert=../compose/tls/out/server.pem --key=../compose/tls/out/server-key.pem --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f gateway.yaml
kubectl -n keycloak-pqc rollout status deploy/keycloak --timeout=300s
kubectl -n keycloak-pqc wait gateway/keycloak --for=condition=Programmed --timeout=120s

echo "Probe: openssl s_client -connect localhost:10443 -CAfile ../compose/tls/out/ca.pem -groups X25519MLKEM768 </dev/null | grep 'Negotiated TLS1.3 group'"
