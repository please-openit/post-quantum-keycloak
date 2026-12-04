#!/usr/bin/env bash
# Applies the patch series on Keycloak 26.8.2, runs the tests of the patched modules and produces the
# replacement jars copied over the official distribution (pqc-dist/build-image.sh). The same jars are installed
# in the local Maven repository as it.pleaseopen.keycloak.pqc.patched:keycloak-*:26.8.2-pqc for the pqc-* modules.
#
# Environment:
#   KEYCLOAK_BUILD_DIR  checkout used for the build (default: .build/keycloak-build, cloned if absent)
#   SKIP_TESTS=1        skip unit tests of the patched modules
#   SKIP_ADMIN_UI=1     do not rebuild the admin console (its algorithm lists then stay unchanged)
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
tag="26.8.2"
src="${KEYCLOAK_BUILD_DIR:-$root/.build/keycloak-build}"
overlay="$here/target/overlay"

if [ ! -d "$src/.git" ]; then
  git clone --quiet --depth 1 --branch "$tag" https://github.com/keycloak/keycloak.git "$src"
fi

cd "$src"
git -c advice.detachedHead=false checkout --quiet --force "$tag"
git clean -fdq -e target -e node_modules
git -c user.name=keycloak-pqc -c user.email=keycloak-pqc@localhost am --quiet --committer-date-is-author-date "$here"/patches/*.patch
echo "Applied $(ls "$here"/patches/*.patch | wc -l | tr -d ' ') patches on Keycloak $tag"

modules="core,crypto/default,saml-core,services"
if [ "${SKIP_ADMIN_UI:-0}" != "1" ]; then
  modules="$modules,js/apps/admin-ui"
fi

# Tests touching the patched areas run in the same reactor invocation as the packaging:
# a goal-only run (surefire:test) would resolve keycloak-core from ~/.m2, i.e. the unpatched upstream jar.
test_filter='*JWS*,*JWK*,*JWE*,*AKP*,*Jwks*,*TokenVerifier*,*XMLSignature*,*SAML2Signature*,*Certificate*,*WebAuthn*,*Hmac*,*RSAVerifier*,*ECDSA*,*EdDSA*'
if [ "${SKIP_TESTS:-0}" != "1" ]; then
  mvn -B -q -pl "$modules" -am package -Dspotless.check.skip=true \
    -Dtest="$test_filter" -Dsurefire.failIfNoSpecifiedTests=false
  echo "Unit tests of patched modules passed"
else
  mvn -B -q -pl "$modules" -am package -DskipTests -Dspotless.check.skip=true
fi

rm -rf "$overlay" && mkdir -p "$overlay"
cp core/target/keycloak-core-$tag.jar "$overlay/org.keycloak.keycloak-core-$tag.jar"
cp crypto/default/target/keycloak-crypto-default-$tag.jar "$overlay/org.keycloak.keycloak-crypto-default-$tag.jar"
cp saml-core/target/keycloak-saml-core-$tag.jar "$overlay/org.keycloak.keycloak-saml-core-$tag.jar"
cp services/target/keycloak-services-$tag.jar "$overlay/org.keycloak.keycloak-services-$tag.jar"
if [ "${SKIP_ADMIN_UI:-0}" != "1" ]; then
  cp js/apps/admin-ui/target/keycloak-admin-ui-$tag.jar "$overlay/org.keycloak.keycloak-admin-ui-$tag.jar"
fi

( cd "$overlay" && shasum -a 256 *.jar > SHA256SUMS )
echo "Overlay jars written to $overlay"

# The pqc-* modules compile against the patched API. The patched jars are installed in the local Maven
# repository under their own coordinates (never over org.keycloak:*:26.8.2), with a dependency-less pom:
# modules declare them before the upstream artifacts so that the patched classes come first on the classpath.
for jar in core crypto-default saml-core services; do
  mvn -B -q install:install-file -Dfile="$overlay/org.keycloak.keycloak-$jar-$tag.jar" \
    -DgroupId=it.pleaseopen.keycloak.pqc.patched -DartifactId="keycloak-$jar" -Dversion="$tag-pqc" \
    -Dpackaging=jar -DgeneratePom=true
done
echo "Patched jars installed as it.pleaseopen.keycloak.pqc.patched:keycloak-*:$tag-pqc"
