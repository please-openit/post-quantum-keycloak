# ADR 0009 — Composite signatures in JOSE: keys, `at_hash`, certificates, project default

- Status: accepted
- Date: 2026-12-05
- Complements ADR 0006 (BouncyCastle primitive)

## Decisions

1. **Algorithms.** The five identifiers of draft-ietf-jose-pq-composite-sigs-07:
   - `ML-DSA-44-ES256`;
   - `ML-DSA-65-ES256`;
   - `ML-DSA-65-ES384`;
   - `ML-DSA-87-ES384`, **project default** (category 5, P-384, consistent with CNSA 2.0 during the transition);
   - `ML-DSA-44-Ed25519`.
2. **Keys.**
   - `priv` = ML-DSA seed (32 B) ‖ classical key: fixed-form RFC 5915 `ECPrivateKey`, or Ed25519 seed.
   - `pub` = ML-DSA public key ‖ uncompressed EC point, or Ed25519 key.
   - On import, `pub` is **recomputed** from `priv` (ML-DSA KeyGen, Q = d·G, Ed25519 public key). The EC scalar must
     be in [1, n-1] and the curve of the `ECPrivateKey` must match the algorithm. A JWK that pairs the private key of
     one key with the public key of another is rejected.
3. **All-or-nothing verification.** A composite signature is valid only if both components are. A JWS whose classical
   component was stripped (fallback to ML-DSA alone) is rejected, as the unit and e2e tests check (`userinfo` → 401,
   `private_key_jwt` rejected). The ML-DSA component signs `M'` with `ctx = Label`. A pure ML-DSA signature of the same
   key is therefore never a valid component (domain separation).
4. **`at_hash` / `c_hash`.** Hash of the classical component, as for ES256, ES384 and EdDSA tokens:
   - SHA-256: `*-ES256`;
   - SHA-384: `*-ES384`;
   - SHA-512: `*-Ed25519`.
5. **Certificates.** The `pqc-keys` providers sign their own self-signed certificates with BouncyCastle PKIX, under
   the key's algorithm (ML-DSA, SLH-DSA or composite, RFC 9881 / 9909 / 10073). Core patch 0005 did not cover
   composites and is no longer on this path. It stays in the series for Keycloak's native code paths that would call
   `CertificateUtilsProvider` with a PQ key, and it is a candidate for removal.
6. **Independent verification.** The e2e tests verify tokens with a Node implementation written from the draft
   (`e2e/lib/pq.js`: noble ML-DSA with context + `node:crypto`). That implementation is itself validated by the A.1
   vectors (`05-composite-vectors`).

## Consequences

- Size: an `ML-DSA-87-ES384` token carries a signature of about 4.7 KB, i.e. about 6.3 KB in base64url. That is barely
  more than ML-DSA-87 alone.
- The draft may still change (labels, prefix). The test vectors will catch it.
