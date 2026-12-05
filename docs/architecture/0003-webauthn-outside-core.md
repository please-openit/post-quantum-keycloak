# ADR 0003 — ML-DSA WebAuthn through a standalone SPI, without upgrading webauthn4j

- Status: accepted
- Date: 2026-12-05

## Context

Keycloak 26.8.2 ships webauthn4j 0.30.3, which does not know the ML-DSA COSE algorithms (-48, -49, -50).
Support arrives in 0.31/0.32. However, webauthn4j ≥ 0.31 depends on **Jackson 3** (`tools.jackson.*`), absent from
the 26.8.2 distribution, which stays on Jackson 2.21.

Upgrading webauthn4j would mean shipping Jackson 3 and the Jackson 3 CBOR module in `lib/main`. The `core` build
(module `mdoc/CborUtil`) also breaks, because it mixes both generations.

## Decision

No WebAuthn core patch. The `pqc-webauthn` module provides a dedicated authenticator and required action
("Post-quantum passkey"). They contain their own `attestationObject` and `authenticatorData` parser (CBOR through the
distribution's Jackson 2), and verify ML-DSA signatures with the JDK.

Credentials are stored with the `webauthn-pqc` type, separate from classical passkeys.

## Consequences

- The PQ WebAuthn verification code is ours. It is a priority audit point: challenge, origin, `rpIdHash`, UP/UV
  flags, counter, attestation format.
- No interoperability with Keycloak's native WebAuthn policy. The two mechanisms coexist.
- To be reassessed when Keycloak moves to Jackson 3 (Keycloak 27).

## Implementation

- `PqcWebAuthn` implements the ceremonies without any Keycloak dependency: client data, authenticator data, AKP COSE
  key, `none` and self-attested `packed` attestations, assertion and counter. `Cbor` measures the length of a CBOR
  item (definite lengths only), and Jackson CBOR decodes the maps.
- The authenticator requires an already identified user, hence sits behind a first factor. Usernameless sign-in is
  not offered.
- The tests are `PqcWebAuthnTest` (unit) and `18-webauthn-pqc` (e2e, software authenticator injected into Puppeteer).
  See the [guide](../guides/webauthn-pqc.md).
