# ADR 0007 — ML-DSA in JOSE (RFC 9964): keys, signature, implementation choices

- Status: accepted
- Date: 2026-12-05

## Context

RFC 9964 defines ML-DSA for JOSE:

- `kty: AKP`, `alg: ML-DSA-44/65/87`;
- `pub` = raw FIPS 204 public key;
- `priv` = 32-byte seed;
- "pure" ML-DSA with an empty context.

JDK 24+ provides ML-DSA (JEP 497), but the PKCS#8 import of a key reduced to its seed depends on the JDK version:
rejected in 24, accepted in 25.

## Decisions

1. **Primitive.** Signing and verification go through the JDK (`SUN` provider). BouncyCastle is only used when the JDK
   does not provide the algorithm (`JcaProviders`).
2. **Canonical seed.** The seed is the only stored form: in the database for generated keys, in the JWK `priv` for
   imported keys. BouncyCastle expands it (`ML-DSA.KeyGen_internal`), then hands it to the JDK in the RFC 9881
   `expandedKey` form, accepted by every JDK that has ML-DSA. The derivation is validated by 15 NIST ACVP vectors
   (keyGen) and by the RFC 9964 A.1 example.
3. **kid.** The `kid` is the RFC 7638 thumbprint over `{alg, kty, pub}` (RFC 9964 §4), i.e. the same value as the
   `jkt` of a DPoP proof.
4. **Key ↔ algorithm binding.** A key's algorithm is read from its encoding (OID), never from the JWS header nor from
   the `alg` member of a client JWK. An ML-DSA-44 key therefore never verifies a JWS announced as `ML-DSA-87`.
   This is stricter than Keycloak's EdDSA verifier, which adopts the JWS `alg` when the JWK has none.
5. **`at_hash` / `c_hash`.** OIDC Core ties these hashes to the hash of the JWS algorithm, and pure ML-DSA has none.
   Choice:
   - SHA-256 for ML-DSA-44 (category 2);
   - SHA-384 for ML-DSA-65 (category 3);
   - SHA-512 for ML-DSA-87 (category 5).

   No specification settles this point as of 2026-12-05. A relying party has to know it, and the choice will be
   aligned if the OpenID Foundation publishes a rule.
6. **Certificate.** Each key carries a self-signed ML-DSA certificate published in `x5c`, which SAML also uses. It is
   produced by `pqc-keys` with BouncyCastle PKIX (ADR 0009 §5).

## Consequences

- Private keys (seeds) are stored in clear in the component configuration, like Keycloak's generated RSA keys. The
  admin API does not return them. Database encryption or a vault must cover them.
- Size of an ML-DSA-87 token: the signature is 4,627 bytes, i.e. 6,170 base64url characters. Measurements and
  recommendations: [benchmarks](../benchmarks/README.md).
