# ADR 0011 — Post-quantum JWE HPKE: what comes from BouncyCastle, what is written from the drafts

- Status: accepted
- Date: 2026-12-05
- Details [ADR 0005](0005-jwe-hpke-mode-key-encryption.md)

## Context

draft-ietf-jose-hpke-pq-pqt-02 registers `HPKE-8` (MLKEM768-P256), `HPKE-9` (MLKEM768-X25519, i.e. X-Wing),
`HPKE-10` (MLKEM1024-P384), `HPKE-12` (ML-KEM-768) and `HPKE-13` (ML-KEM-1024), all with the one-stage **SHAKE256**
KDF and AES-256-GCM. These suites rely on the revised HPKE (draft-ietf-hpke-hpke-06) and on the KEMs of
draft-ietf-hpke-pq-05.

BouncyCastle 1.86 provides an RFC 9180 HPKE with the ML-KEM and X-Wing KEMs, but **only with the two-stage HKDF
KDFs**, and without the MLKEM768-P256 / MLKEM1024-P384 hybrids. JDK 25 has no HPKE (JDK 26: classical KEMs only).

## Decision

1. **Primitives: libraries only.**
   - BC: ML-KEM (`MLKEMGenerator`, `MLKEMExtractor`, private key = 64-byte FIPS 203 seed), X-Wing
     (`XWingKEMGenerator`, `XWingKEMExtractor`), P-256/P-384 arithmetic, X25519, SHAKE128/256, SHA3-256.
   - JDK: AES-GCM.
2. **Glue written from the drafts** (`pqc-common`, package `hpke`):
   - one-stage key schedule and `LabeledDerive` (hpke-hpke-06 §4.4 and §5.1); base mode, single-shot (sequence 0);
   - `DeriveKeyPair` (hpke-pq-05);
   - QSF hybrids MLKEM768-P256 and MLKEM1024-P384 (concrete-hybrid-kems): 32-byte seed expanded with SHAKE256 into an
     ML-KEM seed (64) and a curve seed (128 bytes for P-256, 48 for P-384), scalar by rejection sampling,
     `ss = SHA3-256(ss_ML-KEM ‖ x(ECDH) ‖ ct_EC ‖ pk_EC ‖ label)`;
   - X-Wing public key from the seed (BC does not expose it);
   - JWE: `Recipient_structure` = `"JOSE-HPKE rcpt" ‖ 0xFF ‖ enc ‖ 0xFF`, `ek` header, empty HPKE aad in KE mode;
     integrated and KE modes in `HpkeJwe`.
3. **Validation with third-party vectors, in Java and in JavaScript.**
   - hpkewg/hpke-pq `test-vectors.json`: `DeriveKeyPair`, public key and decapsulation for the five KEMs; key
     schedule, decryptions and exports for the one-stage vector (MLKEM768-P256, SHAKE128, AES-256-GCM).
   - draft-ietf-jose-hpke-pq-pqt-02 `examples/jose-vectors.json`: the ten examples (five algorithms, integrated and KE
     modes) are decrypted by `HpkeJwe`, by Keycloak's `JWE` class (KE variants, through the patch 0003 locator) and by
     the JavaScript implementation of the e2e tests (`e2e/lib/hpke.js`, noble).
   - These vectors exercise the only published one-stage KDF (SHAKE128); SHAKE256 has no dedicated HPKE vector, but it
     is covered by the JOSE examples (which all use it) and by `DeriveKeyPair`.
4. **Keycloak: `-KE` variants only.**
   - One `CekManagementProviderFactory` per algorithm (id = JOSE name): they show up in the console and in the
     discovery document (`id_token_encryption_alg_values_supported`…).
   - `JWEAlgorithmProviderLocator` for decryption (`JWE.verifyAndDecodeJwe`).
   - `hpke-generated` key provider (`use: enc`, `kty: AKP`, default `HPKE-10-KE`).

   The integrated mode stays in the library (ADR 0005).
5. **Keys.** `HpkePublicKey` / `HpkePrivateKey` carry the raw HPKE serialization and the JOSE algorithm.
   `getEncoded()` of the private key returns `null`: the seed only leaves through `seed()`, a copy wiped after use.
   Only the seed is stored in the database (undeclared configuration entry, as for signing keys).
6. **Out of scope.** PSK mode (`psk_id`), classical HPKE algorithms `HPKE-0…7`, ChaCha20-Poly1305, multi-recipient
   JWE JSON.

## Consequences

- The HPKE glue and the QSF combiner are **audit points**: construction of the labelled inputs, point validation (on
  the curve, not at infinity; cofactor 1), wiping of secrets, CEK length check.
- The day BC (or the JDK) provides HPKE-pq with SHAKE256, `Hpke` can be replaced behind the same interface; the
  vectors remain the reference.
- The drafts are in WGLC or in the RFC Editor queue: identifiers and constructions may still change. They are isolated
  in `HpkeAlgorithm` and `QsfHybridKem`.
