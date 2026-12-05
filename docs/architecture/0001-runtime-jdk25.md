# ADR 0001 — Runtime: Keycloak 26.8.2 on JDK 25

- Status: accepted
- Date: 2026-12-04

## Context

The official image `quay.io/keycloak/keycloak:26.8.2` ships OpenJDK 21.0.13. JDK 21 provides neither ML-DSA nor ML-KEM
(JEP 496/497, JDK 24), nor the TLS 1.3 hybrid key exchange (JEP 527, JDK 27, backported to 25.0.5).
Keycloak 26.x officially supports JDK 17, 21 and 25.

## Decision

- The `please-open-it/keycloak-pqc:26.8.2` image copies `/opt/keycloak` from the official image onto
  `eclipse-temurin:25-jre` (25.0.5.1 as of 2026-12-04).
- The providers are compiled with `release 21`: they use `javax.crypto.KEM` (JDK 21) and reach ML-DSA / ML-KEM through
  their JCA names, with no compile-time dependency on JDK 24+ APIs.
- BouncyCastle is never bundled in our jars: we use `bcprov-jdk18on` 1.86, already present in the distribution.
  Order of preference: the JDK's native provider, then BouncyCastle for what the JDK does not provide.
- FIPS mode is not covered (the FIPS image stays on JDK 21, and the validated PQC scope of BC-FJA is not confirmed).

## Consequences

- Ubuntu replaces UBI 9 as the base; the non-root user is UID 1000.
- Image updates follow two streams: the Keycloak tag and the JDK 25 CPU updates.
- BouncyCastle 1.87 (2026-11-11) is not used: 1.86 covers ML-DSA, SLH-DSA, composites, ML-KEM, X-Wing, FrodoKEM and
  HPKE.
