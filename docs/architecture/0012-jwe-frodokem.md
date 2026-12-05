# ADR 0012 — FrodoKEM for JWE HPKE: private identifiers and a seed-derived key

- Status: accepted (experimental)
- Date: 2026-12-05
- Complements [ADR 0011](0011-jwe-hpke-implementation.md)

## Context

The CIRG statement of 30 November 2026 recommends an alternative to *structured* lattices. For encryption, the mature
candidate is **FrodoKEM**, which relies on LWE without ring or module structure. It is cited by the BSI (TR-02102-1)
and ANSSI, and its ISO/IEC 18033-2 standardization is in progress. BouncyCastle 1.86 implements it
(`FrodoKEMKeyPairGenerator`, `FrodoKEMGenerator`, `FrodoKEMExtractor`) in the *salted* variant of the ISO project,
under the names `frodokem976aes/shake` and `frodokem1344aes/shake`. The JDK does not offer it.

Three constraints apply:

1. **No identifier.** There is neither an HPKE kem_id nor a JOSE `alg` for FrodoKEM.
2. **Sizes.** The public key is 15,632 bytes (976) or 21,520 bytes (1344), the ciphertext 15,792 or 21,696 bytes. The
   BouncyCastle private key is 31,296 or 43,088 bytes.
3. **Keycloak storage.** A component's configuration is stored in `COMPONENT_CONFIG.VALUE`, an `NVARCHAR(2000)` column
   (jpa-changelog-2.5.0). The private key does not fit in that column.

## Decision

- **Private JOSE algorithms**, in Key Encryption mode only:

  | `alg` | KEM | Private kem_id | Level |
  |---|---|---|---|
  | `HPKE-X-FRODO976-AES-KE` | FrodoKEM-976-AES | `0xFF00` | 3 |
  | `HPKE-X-FRODO976-SHAKE-KE` | FrodoKEM-976-SHAKE | `0xFF01` | 3 |
  | `HPKE-X-FRODO1344-AES-KE` | FrodoKEM-1344-AES | `0xFF02` | 5 |
  | `HPKE-X-FRODO1344-SHAKE-KE` | FrodoKEM-1344-SHAKE | `0xFF03` | 5 |

  - These algorithms reuse the rest of the registered suites: one-stage HPKE with SHAKE256, AES-256-GCM,
    `Recipient_structure` and `ek` header.
  - The `HPKE-X-` prefix marks them as experimental (`HpkeAlgorithm.experimental()`).
  - The kem_ids are chosen far from the values assigned by IANA. They have no interoperability value.
- **Private key = 32-byte seed.** The key pair is regenerated on each load by `FrodoKEMKeyPairGenerator`. It is given
  a deterministic `SecureRandom` that serves the stream `SHAKE256("FrodoKEM-HPKE-KeyGen" ‖ seed)`. FrodoKEM key
  generation draws randomness only once (`s ‖ seedSE ‖ z`, in a single `nextBytes` call). This mechanism is therefore
  equivalent to normal FrodoKEM key generation with randomness derived from a seed, as the ML-KEM (`d ‖ z`) and X-Wing
  seeds do. The private JWK carries the seed (`priv`), exactly like the project's other AKP keys.
- **Safeguard.** The `FrodoKemHpkeTest` test pins the SHA-256 fingerprints of the public keys derived from a fixed
  seed, recorded with BouncyCastle 1.86. If a BouncyCastle upgrade changed how randomness is consumed, existing realm
  keys would change silently: the test then fails the build. The e2e tool `e2e/tools/FrodoKem.java` rewrites the
  derivation separately, and the e2e tests check that Keycloak and that tool agree.
- **No integrated mode**, for the same reason as in [ADR 0005](0005-jwe-hpke-mode-key-encryption.md).

## Consequences

- **Sizes.**
  - A FrodoKEM-1344 realm key adds about 29 KB to the JWKS.
  - An encrypted ID token exceeds 29 KB and a request object about 30 KB, which requires POST, PAR or `request_uri`.
  - These sizes are acceptable for back-channel exchanges, but not in GET requests nor in a cookie.
- **CPU cost.** The key pair is regenerated on every decryption. Measured ([benchmarks](../benchmarks/README.md)):
  decapsulation takes 10 ms (976-SHAKE) to 30 ms (1344-AES), against 0.6 ms for `HPKE-10-KE`.
- **No interoperability.** The client must use `pqc-common`, or reimplement the HPKE glue and the seed derivation
  described here. This is documented in the [JWE guide](../guides/jwe-hpke.md).
- **Dependency on an internal BouncyCastle behaviour**, the single `nextBytes` call. It is covered by the known-answer
  test, and it is an audit point.
- **Revision.** If the IETF registers FrodoKEM for HPKE or JOSE, the private identifiers will be replaced and kept for
  reading during one key rotation.
