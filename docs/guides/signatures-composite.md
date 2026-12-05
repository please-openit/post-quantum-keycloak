# Guide: composite (hybrid) ML-DSA + ECDSA/EdDSA signatures

A composite signature combines ML-DSA and a classical algorithm in a single JWS signature. It stays secure as long as
**either** algorithm holds. It is the recommended strategy during the transition, and the **project default**
(`ML-DSA-87-ES384`). See [ADR 0006](../architecture/0006-composite-bouncycastle.md) and
[ADR 0009](../architecture/0009-composite-jose.md).

## Algorithms (draft-ietf-jose-pq-composite-sigs-07)

| `alg` | ML-DSA | Classical | Pre-hash | `at_hash` | Max signature |
|---|---|---|---|---|---|
| `ML-DSA-44-ES256` | 44 | ECDSA P-256 | SHA-256 | SHA-256 | 2,492 B |
| `ML-DSA-65-ES256` | 65 | ECDSA P-256 | SHA-512 | SHA-256 | 3,381 B |
| `ML-DSA-65-ES384` | 65 | ECDSA P-384 | SHA-512 | SHA-384 | 3,413 B |
| `ML-DSA-87-ES384` | 87 | ECDSA P-384 | SHA-512 | SHA-384 | 4,731 B |
| `ML-DSA-44-Ed25519` | 44 | Ed25519 | SHA-512 | SHA-512 | 2,484 B |

## Setup

The steps are the same as for ML-DSA ([guide](signatures-ml-dsa.md)), with these providers:

- `composite-generated`: *Algorithm* parameter; `ML-DSA-87-ES384` by default;
- `composite-imported`: private AKP JWK, `priv` = ML-DSA seed ‖ `ECPrivateKey` (RFC 5915) or Ed25519 seed. `pub` is
  recomputed and compared.

`private_key_jwt` clients: `kty: AKP` JWK with a composite `alg`. Both components are verified.

## For relying parties

To verify a composite token:

1. split the signature: the first `N` bytes are the ML-DSA signature (2,420, 3,309 or 4,627 B), the rest is the
   classical signature (DER for ECDSA);
2. compute `M' = "CompositeAlgorithmSignatures2025" ‖ Label ‖ 0x00 ‖ PH(JWS signing input)`;
3. verify ML-DSA over `M'` with `ctx = Label`, and the classical signature over `M'`. **Both** must succeed.

Reference implementation in the tests: `e2e/lib/pq.js` (`compositeVerify`). BouncyCastle ≥ 1.86:
`Signature.getInstance("MLDSA87-ECDSA-P384-SHA512")`.

## Tests

- Unit (`CompositeTest`):
  - the draft's A.1 vectors (key, signature, verification);
  - stripping or altering either component;
  - pure ML-DSA signature of the same key;
  - JWK with a foreign `pub`;
  - zero EC scalar, wrong curve.
- e2e:
  - `05-composite-vectors`: the Node implementation against the vectors;
  - `12-composite`: the 5 algorithms with a browser login, `at_hash`, userinfo, refresh, rejection of a token whose
    classical component was stripped;
  - import of the ML-DSA-87-ES384 vector (same `kid`);
  - composite `private_key_jwt`, accepted, then refused once the classical component is stripped.
