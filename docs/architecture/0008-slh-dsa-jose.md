# ADR 0008 — SLH-DSA in JOSE: level 1 from the draft, experimental level 5

- Status: accepted
- Date: 2026-12-05

## Context

SLH-DSA (FIPS 205) relies on hash functions only. It is the recommended alternative when confidence in structured
lattices drops (CIRG, 2026-11-30).

draft-ietf-cose-sphincs-plus-11 registers two JOSE identifiers, `SLH-DSA-SHA2-128s` and `SLH-DSA-SHAKE-128s`:

- `kty: AKP`;
- `pub` = PK.seed ‖ PK.root (32 bytes);
- `priv` = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root (64 bytes);
- empty context.

The JDK does not provide SLH-DSA.

## Decisions

1. **Primitive.** BouncyCastle 1.86 (level 2): JCA `Signature` `SLH-DSA-*`, "hedged" signing (fresh randomness for
   every signature, allowed by the draft §6.4).
2. **Private key validation.** PK.root is recomputed from SK.seed and PK.seed (`SLH-DSA.KeyGen_internal`) and compared
   in constant time with the value provided (draft §6.2, FIPS 205 §3.1). The derivation is validated by the draft's
   two JOSE examples, which BouncyCastle and `@noble/post-quantum` both reproduce.
3. **Level 5.** `SLH-DSA-SHA2-256s`, `SLH-DSA-SHAKE-256s` and `SLH-DSA-SHAKE-256f` are exposed under **experimental**
   identifiers built like those of the draft (`PqAlgorithm.registered() == false`). No guaranteed interoperability.
4. **AKP codec.** Keycloak's core (patch 0002) only knows ML-DSA. `PqAkpKeyCodec` (ServiceLoader) gives it the `pub`
   encoding of SLH-DSA keys for the JWKS, client JWKs and thumbprints.
5. **`at_hash`.** SHA-256 at level 1, SHA-512 at level 5 (same rule as ADR 0007).

## Measurements (Apple M-series, BC 1.86, JDK 24)

| Algorithm | Signature | Sign | Verify | Access token (characters) |
|---|---|---|---|---|
| SLH-DSA-SHA2-128s / SHAKE-128s | 7,856 B | ~0.42 s | < 1 ms | ~11,000 |
| SLH-DSA-SHA2-256s / SHAKE-256s | 29,792 B | ~0.7 s | ~1 ms | ~40,700 |
| SLH-DSA-SHAKE-256f | 49,856 B | ~70 ms | ~1 ms | ~67,500 |

## Consequences

- **Throughput.** A sign-in signs the ID token and the access token. With an `s` variant, that is almost one second
  of CPU per sign-in. SLH-DSA suits root keys and low-volume uses, or a second signature (dual key strategy). It does
  not suit the default algorithm of a high-traffic realm.
- **Size.** Beyond 64 KiB, Keycloak (Quarkus) rejects an `Authorization` header with **431**. SLH-DSA-SHAKE-256f
  tokens exceed that limit, which the e2e test checks. Two workarounds:
  - send the token in the body (RFC 6750 §2.2);
  - raise `quarkus.http.limits.max-header-size` and the proxies' limits.
