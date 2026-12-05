# ADR 0006 — Composite signatures: BouncyCastle 1.86 primitive, validated with the draft's vectors

- Status: accepted
- Date: 2026-12-05

## Context

draft-ietf-jose-pq-composite-sigs-07 reuses the construction of RFC 10073:

- message representative `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M)`;
- ML-DSA with `ctx = Label`;
- classical signature over `M'`;
- concatenation of both signatures.

BouncyCastle 1.86 exposes these composites as JCA algorithms (`MLDSA87-ECDSA-P384-SHA512`, etc.).

## Verification

The five JOSE vectors of appendix A.1 of draft-07 were verified with `Signature.getInstance(<BC name>, "BC")`, with
the `raw_composite_public_key` wrapped in an SPKI under the RFC 10073 OID:

| JOSE `alg` | BC algorithm | OID | Verification |
|---|---|---|---|
| ML-DSA-44-ES256 | MLDSA44-ECDSA-P256-SHA256 | 1.3.6.1.5.5.7.6.40 | OK |
| ML-DSA-44-Ed25519 | MLDSA44-Ed25519-SHA512 | 1.3.6.1.5.5.7.6.39 | OK |
| ML-DSA-65-ES256 | MLDSA65-ECDSA-P256-SHA512 | 1.3.6.1.5.5.7.6.45 | OK |
| ML-DSA-65-ES384 | MLDSA65-ECDSA-P384-SHA512 | 1.3.6.1.5.5.7.6.46 | OK |
| ML-DSA-87-ES384 | MLDSA87-ECDSA-P384-SHA512 | 1.3.6.1.5.5.7.6.49 | OK |

## Decision

Composites belong to **level 2** (library): no cryptographic glue of our own. Our code is limited to the JOSE
encoding:

- `pub` = raw composite key;
- `priv` = ML-DSA seed ‖ classical private key, in the RFC 10073 format;
- mapping between the JOSE `alg` and the BC name.

The draft's vectors remain regression tests of the module.

## Consequences

- Dependency on BouncyCastle tracking the draft: a change of prefix or label would be caught by the vectors.
- The JDK provides no composite. There is no native path.
