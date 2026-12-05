# ADR 0005 — JWE HPKE: Key Encryption mode in Keycloak, integrated mode as a library

- Status: accepted; implementation detailed by [ADR 0011](0011-jwe-hpke-implementation.md)
- Date: 2026-12-05

## Context

draft-ietf-jose-hpke-encrypt-22 defines two modes:

- **integrated** (`alg: HPKE-n`, no `enc`): HPKE encrypts the content directly;
- **Key Encryption** (`alg: HPKE-n-KE`, `enc: A256GCM`…): HPKE encrypts the CEK, and the `ek` header carries the
  encapsulated key.

Keycloak's JWE model (`JWE`, `JWERegistry`) always separates key management (`alg`) from content encryption (`enc`).
The integrated mode does not fit without rewriting `JWE`.

## Decision

- Keycloak (ID token, userinfo, JARM, request object) only exposes the `-KE` variants, through the
  `JWEAlgorithmProviderLocator` SPI (patch 0003) and the generic `ek` header.
- The integrated mode is implemented and tested in `pqc-common`, for Java clients, but is not wired into Keycloak.
- The HPKE primitive is BouncyCastle's when it covers the suite. Otherwise, the HPKE glue (draft-ietf-hpke-hpke-05,
  one-stage SHAKE256 KDF) is written by us on top of the JDK and BC KEMs and KDFs, and validated with third-party test
  vectors.

## Consequences

- Compatible clients: libraries implementing `HPKE-n-KE` (checked in e2e with an independent Node implementation).
- Any HPKE glue is an audit point (key schedule, nonce, `info`).
