#!/usr/bin/env bash
# Assembles the Docker build context (providers + patched core jars) and builds the Keycloak PQC image.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
ctx="$here/target/docker"
image="${IMAGE:-please-open-it/keycloak-pqc:26.8.2}"

rm -rf "$ctx" && mkdir -p "$ctx/providers" "$ctx/lib-overlay"
cp "$here/src/docker/Dockerfile" "$ctx/"
if compgen -G "$here/target/providers/*.jar" > /dev/null; then cp "$here"/target/providers/*.jar "$ctx/providers/"; fi
if compgen -G "$root/keycloak-patches/target/overlay/*.jar" > /dev/null; then cp "$root"/keycloak-patches/target/overlay/*.jar "$ctx/lib-overlay/"; fi
docker build -t "$image" "$ctx"
