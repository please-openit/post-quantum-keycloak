# Guide: SLH-DSA signatures

SLH-DSA (FIPS 205) is the post-quantum signature based on hash functions only. It does not depend on any lattice
assumption. Its signatures are large and slow to produce. See [ADR 0008](../architecture/0008-slh-dsa-jose.md).

## Algorithms

| `alg` | Status | `pub` / `priv` | Signature |
|---|---|---|---|
| `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` | draft-ietf-cose-sphincs-plus-11 | 32 / 64 B | 7,856 B |
| `SLH-DSA-SHA2-256s`, `SLH-DSA-SHAKE-256s` | experimental (level 5) | 64 / 128 B | 29,792 B |
| `SLH-DSA-SHAKE-256f` | experimental (level 5) | 64 / 128 B | 49,856 B |

## Setup

The steps are the same as for ML-DSA (see the [ML-DSA guide](signatures-ml-dsa.md)), with these providers:

- `slh-dsa-generated`: *Algorithm* parameter; `SLH-DSA-SHAKE-128s` by default;
- `slh-dsa-imported`: private AKP JWK. `priv` = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root. PK.root is checked on import.

## When to use it

- **Yes**:
  - long-lived, low-volume keys (SAML metadata signing, request objects of critical clients);
  - second signature in a dual key strategy, to diversify the assumptions;
  - `private_key_jwt` clients whose key must survive a break of structured lattices.
- **No**: default algorithm of a high-traffic realm. A sign-in costs ~0.8 s of CPU with the `128s` variant.

## Sizes and HTTP limits

| Algorithm | Access token | `Authorization: Bearer` |
|---|---|---|
| 128s | ~11,000 characters | OK |
| 256s | ~40,700 characters | OK with Keycloak; check every proxy |
| 256f | ~67,500 characters | **431**: beyond the 64 KiB limit |

For the level 5 variants, there are two options:
- send the token in the request body (`access_token`, RFC 6750 §2.2);
- raise `quarkus.http.limits.max-header-size` as well as the limits of Envoy (`max_request_headers_kb`) and of the
  other proxies.

## Tests

- Unit (`SlhDsaTest`, `PqKeyProviderTest`):
  - the draft's JOSE examples;
  - forged PK.root refused;
  - key generation, signing and verification for the 5 sets;
  - AKP codec;
  - parameter set confusion.
- e2e (`e2e/tests/11-slh-dsa.test.js`):
  - browser login with 128s, verification with `@noble/post-quantum`, userinfo, refresh;
  - level 5 with `client_credentials`, token sent in the body, 431 limit;
  - import of the draft's example;
  - SLH-DSA-SHAKE-128s `private_key_jwt`, with the client key parsed by the AKP codec.
