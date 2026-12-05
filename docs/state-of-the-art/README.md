# State of the art: post-quantum cryptography for Keycloak (Java)

> As of 2026-12-04. IETF and NIST statuses move fast: every identifier that is not yet stable is isolated in a single
> registry in the code (`pqc-common`), together with the version of the document it implements.

## 1. Threat and regulatory context

### 1.1 What was published in early December 2026

| Date | Source | Content |
|---|---|---|
| 2026-11-16 | Anthropic → Cryptography Incident Review Group (CIRG) | 4 papers. The main one describes a quasi-polynomial **quantum** algorithm for some Ring-LWE / Module-LWE instances, found with the help of an unreleased model. The speed-up grows with the degree `n` of the ring. |
| 2026-11-30 | CIRG statement | The parameters of ML-KEM / ML-DSA (`n = 256`, security scaled through the rank `k`) remain out of reach: more than 2^1000 quantum operations for the smallest sets. Recommendations: continue the migration, use the **highest possible security level**, use **hybrid constructions**. |
| 2026-12-02 | NSA, press release "NSA Advises Immediate Transition to Post-Quantum Cryptography" | Frontier AI companies disclosed findings that "impact the security of certain cryptographic systems". **No algorithm named**. Asks to accelerate CNSA 2.0, inventory cryptographic dependencies and ensure crypto agility. |
| 2026-12-02 | NSA / CISA / ONCD, joint statement | Recent AI advances do not constitute an "immediate and widespread" threat. |
| 2026-12-04 | ANSSI opinion (reported by the Clever Cloud post "Post-quantum cryptography: where we stand" of the same day) | As far as is known, no immediate practical consequence; continue the post-quantum migration, in hybrid mode. |
| 2026-12 | Industry statement (Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI, Oracle) | Support for accelerating the migration to the NIST PQC standards. |

**Reading.** Nothing public shows a classical break of RSA/ECC. The only concrete public result **weakens long-term
confidence in structured lattices** (the family of ML-KEM and ML-DSA) without breaking the standardized parameter
sets. Two consequences for the design:

1. **Hybridise**: a classical + PQ construction stays secure as long as either one holds (against "harvest now,
   decrypt later" for encryption, and against a future weakness of ML-DSA for signatures).
2. **Diversify the assumptions**: offer an alternative outside structured lattices — SLH-DSA (hash-based), FrodoKEM
   (unstructured lattices) and, later, HQC (codes).

### 1.2 Timelines and doctrines

| Authority | Position |
|---|---|
| NIST FIPS 203 / 204 / 205 (2024-08-13) | ML-KEM, ML-DSA, SLH-DSA final. |
| NIST FIPS 206 (FN-DSA / Falcon) | Submitted for approval in 2025-08; no final version as of 2026-12-04. |
| NIST HQC ("FIPS 207") | Selected on 2025-03-11; finalization expected in 2027. |
| NIST IR 8547 (final 2026-10) | Quantum-vulnerable algorithms **deprecated after 2030, disallowed after 2035**. ML-KEM-768 recommended by default. Hybrids would not be covered by the 2035 ban. |
| NSA CNSA 2.0 | ML-KEM-1024, ML-DSA-87, LMS/XMSS (firmware), AES-256, SHA-384/512. Web, servers and cloud exclusively CNSA 2.0 by 2033. |
| ANSSI | Hybridisation strongly recommended for any product protecting data beyond 2030. |
| BSI TR-02102-1 (2026-01) | Hybridisation recommended (classical + ML-KEM-768/1024); FrodoKEM and Classic McEliece cited as conservative options. |
| EU ECCG | ML-KEM and ML-DSA must not be used alone. |

**Consequence for a European operator**: hybrid is expected in practice (France, Germany, EU certification), while
pure PQ remains necessary for interoperability and strict CNSA 2.0 compliance.

## 2. Selection method

Order of preference set by the requirements:

1. **Native implementation of the language** (JDK).
2. **Reliable and popular community library** (BouncyCastle, webauthn4j).
3. **In-house implementation of an RFC** or, failing that, of an IETF draft.
4. **In-house implementation of a peer-reviewed publication**.

Additional rule: **no cryptographic primitive is reimplemented**. Levels 3 and 4 only cover the protocol "glue" (JOSE
encodings, construction of composite messages, JOSE HPKE, XMLDSig URIs) on top of level 1 and 2 primitives. Level 4 is
not needed: every primitive selected is standardized (FIPS) or published and analysed (FrodoKEM, X-Wing), and
available in the JDK or BouncyCastle.

## 3. Catalogue of Java implementations

### 3.1 Level 1 — OpenJDK

| Feature | JDK | Detail |
|---|---|---|
| KEM API `javax.crypto.KEM` | 21 (JEP 452) | Generic encapsulation/decapsulation interface. |
| **ML-KEM-512/768/1024** | 24 (JEP 496) | SunJCE provider, `KeyPairGenerator`/`KEM` "ML-KEM". |
| **ML-DSA-44/65/87** | 24 (JEP 497) | SUN provider, `Signature` "ML-DSA", **empty context only**, no API for `ctx`. |
| HSS/LMS | 21 | **Verification only** (SUN). |
| KDF API | 25 (JEP 510) | HKDF. |
| HPKE (RFC 9180) | 26 | `Cipher.getInstance("HPKE")`, classical KEMs only. |
| ML-DSA in jarsigner | 26 | — |
| **TLS 1.3 hybrid X25519MLKEM768** | 27 (JEP 527), backported to 25.0.5 | Enabled by default. Measured on 25.0.5: only X25519MLKEM768 is backported (SecP256r1MLKEM768 and SecP384r1MLKEM1024 expected in 27), and the server follows the client's order (see [hybrid TLS](../guides/hybrid-tls.md)). |
| ML-DSA in TLS certificates/signatures | none | No ML-DSA in JSSE as of 2026-12. |
| SLH-DSA, XMSS, FN-DSA, FrodoKEM, HQC | none | — |

Available versions: JDK 25 LTS (Temurin 25.0.5.1 of 2026-11-17), JDK 26, JDK 27 (GA 2026-09-15).
Keycloak 26.8 supports JDK 17, 21 and 25; the official image stays on JDK 21.

### 3.2 Level 2 — libraries

| Library | Version | PQC |
|---|---|---|
| **BouncyCastle** `bcprov-jdk18on` | 1.86 (in Keycloak 26.8.2), 1.87 (2026-11-11) | ML-DSA (with `ContextParameterSpec`), HashML-DSA, SLH-DSA (12 sets), ML-KEM, FrodoKEM, Classic McEliece, HQC, NTRU, pre-standard Falcon, LMS/HSS and XMSS in the core (1.86), composite signatures (tracking draft-ietf-lamps-pq-composite-sigs since 1.82/1.83), composite ML-KEM for CMS, HPKE with ML-KEM and X-Wing variants (1.86), BCJSSE with X25519MLKEM768 by default (1.87). No JOSE layer. 1.87 breaks HQC compatibility. |
| BC-FJA (FIPS) | 2.1.x, CMVP #4943 | Validated PQC scope not confirmed → FIPS mode out of scope. |
| **webauthn4j** | 0.32.0 | ML-DSA (COSE -48/-49/-50, kty AKP), JDK 24+ or bcprov 1.86. Keycloak 26.8.2 ships 0.30.3. |
| Nimbus JOSE+JWT | 10.x | ML-DSA on the roadmap, not shipped. |
| jose4j | — | No PQC identified. |
| Apache Santuario (xmlsec) | 3.0.6 / 4.0.4 | No ML-DSA; algorithm registration API available (`SignatureAlgorithm.register`, `JCEMapper`). |
| liboqs-java | 0.3.0 | States it is meant for prototyping only. Discarded. |
| JavaScript (independent tests) | `@noble/post-quantum` 0.7, `@noble/curves` 2.x | ML-DSA, SLH-DSA, ML-KEM, X-Wing. Used as an **independent reference implementation** in the e2e tests. |

### 3.3 Level 3 — standards and drafts implemented as "glue"

| Document | Status | Content used |
|---|---|---|
| **RFC 9964** — ML-DSA for JOSE and COSE | Proposed Standard, 2026-05 | `kty: AKP`, `alg: ML-DSA-44/65/87`, `pub` = FIPS 204 public key, `priv` = **32-byte seed**, pure ML-DSA, empty context. Thumbprint: `alg`, `kty`, `pub`. |
| draft-ietf-jose-pq-composite-sigs-07 | WG draft, 2026-11-23 | `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519`; refers to **RFC 10073** for the construction. |
| **RFC 10073** — Composite ML-DSA (X.509) | Proposed Standard, 2026-11 | `M' = "CompositeAlgorithmSignatures2025" ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M)`; ML-DSA signs `M'` with `ctx = Label`, the classical algorithm signs `M'`; signature = `mldsaSig ‖ tradSig` (DER-encoded ECDSA). |
| draft-ietf-cose-sphincs-plus-11 | IESG | `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` in JOSE, `kty: AKP`, 32-byte `pub`, 64-byte `priv`. |
| draft-ietf-jose-hpke-encrypt-22 | RFC Editor Queue | JWE HPKE, integrated mode (`HPKE-n`) and Key Encryption mode (`HPKE-n-KE`, `ek` header). |
| draft-ietf-jose-hpke-pq-pqt-02 | WGLC | `HPKE-8` (ML-KEM-768+P-256), `HPKE-9` (ML-KEM-768+X25519), `HPKE-10` (ML-KEM-1024+P-384), `HPKE-12` (ML-KEM-768), `HPKE-13` (ML-KEM-1024), SHAKE256 KDF, AES-256-GCM, `kty: AKP`. |
| draft-ietf-hpke-hpke-05, draft-ietf-hpke-pq-05 | WG drafts | Revised HPKE (one-stage SHAKE256 KDF), ML-KEM KEM (private key = 64-byte seed) and hybrids. |
| draft-ietf-cose-pqc-kem-01 | WG draft | COSE only; replaces draft-ietf-jose-pqc-kem (abandoned). |
| draft-eastlake-rfc9231bis-xmlsec-uris-11 | Individual | XMLDSig URIs `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87`, `#slh-dsa-*`, `#ml-kem-*`, `#x-wing`. |
| RFC 9881 / 9909 / 9935 | Proposed Standards | ML-DSA, SLH-DSA, ML-KEM in X.509 (OIDs, SPKI encodings) — `x5c` and SAML certificates. |
| RFC 10024 | Proposed Standard, 2026-08 | Hybrid TLS groups (X25519MLKEM768 = 0x11EC). |
| draft-ietf-tls-mldsa-05 | Last Call | ML-DSA in TLS 1.3 (supported by neither JSSE nor Envoy). |
| WebAuthn | — | COSE -48/-49/-50; no FIDO-certified authenticator supports ML-DSA as of 2026-12. |
| OAuth / OpenID Foundation | — | No PQC profile (FAPI, OIDC) published. |

**Composites and BouncyCastle.** The five JOSE vectors of draft-ietf-jose-pq-composite-sigs-07 (appendix A.1) verify
with the composite algorithms of BouncyCastle 1.86 (`MLDSA87-ECDSA-P384-SHA512`…). Composites therefore belong to
level 2, not to in-house glue: only the JOSE encoding has to be written
([ADR 0006](../architecture/0006-composite-bouncycastle.md)).

### 3.4 Level 4 — publications

Not used. FrodoKEM (NIST round 3 submission, ISO standardization in progress, recommended by BSI/ANSSI) has no JOSE
identifier: we define documented **private, experimental** identifiers (see § 5.3), reusing the JOSE HPKE
construction.

## 4. Algorithm families: properties and sizes

### 4.1 Signatures

| Algorithm | Assumption | NIST level | Public key | Signature | JOSE |
|---|---|---|---|---|---|
| ML-DSA-44 | Structured lattices (Module-LWE/SIS) | 2 | 1,312 B | 2,420 B | RFC 9964 |
| ML-DSA-65 | same | 3 | 1,952 B | 3,309 B | RFC 9964 |
| **ML-DSA-87** | same | 5 | 2,592 B | 4,627 B | RFC 9964, CNSA 2.0 |
| SLH-DSA-SHA2-128s | Hash functions | 1 | 32 B | 7,856 B | draft cose-sphincs-plus |
| SLH-DSA-SHAKE-256s | same | 5 | 64 B | 29,792 B | experimental identifier |
| SLH-DSA-SHAKE-256f | same | 5 | 64 B | 49,856 B | experimental identifier |
| **ML-DSA-87-ES384** | Lattices + ECDLP | 5 | 2,689 B | ~4,730 B | draft jose composite-07 |
| FN-DSA (Falcon) | NTRU lattices | 1/5 | 897/1,793 B | 666/1,280 B | FIPS 206 not published → discarded |
| LMS/XMSS | Hash, **stateful** | — | — | — | Unsuited to token signing by a cluster (risk of state reuse) → discarded |

Watch out: in base64url, an ML-DSA-87 signature is ~6.2 KB and an SLH-DSA-SHAKE-256f one ~66 KB. GET `id_token_hint`
parameters, redirect URLs and HTTP headers (proxy, Quarkus) must be sized accordingly.

### 4.2 Key encapsulation mechanisms (KEM)

| Algorithm | Assumption | Level | Public key | Ciphertext | JOSE |
|---|---|---|---|---|---|
| ML-KEM-768 | Structured lattices | 3 | 1,184 B | 1,088 B | `HPKE-12` |
| **ML-KEM-1024** | same | 5 | 1,568 B | 1,568 B | `HPKE-13`, CNSA 2.0 |
| ML-KEM-768 + X25519 | hybrid | 3 | 1,216 B | 1,120 B | `HPKE-9` |
| ML-KEM-768 + P-256 | hybrid | 3 | 1,249 B | 1,153 B | `HPKE-8` |
| **ML-KEM-1024 + P-384** | hybrid | 5 | 1,665 B | 1,665 B | `HPKE-10` |
| FrodoKEM-976 / -1344 | **Unstructured lattices** (LWE) | 3 / 5 | 15,632 / 21,520 B | 15,792 / 21,696 B (ISO salted variant) | private identifier `HPKE-X-FRODO*-KE` |
| HQC | Quasi-cyclic codes | 1/3/5 | 2–7 KB | 4–14 KB | unstable spec (BC 1.87 incompatible) → postponed |
| Classic McEliece | Goppa codes | 5 | ~1 MB | ~200 B | public key incompatible with a JWKS → discarded |

## 5. Keycloak surfaces and choices

### 5.1 Matrix

| Keycloak surface | Mechanism | Algorithms shipped | Source |
|---|---|---|---|
| Realm keys, token JWS (access, ID, refresh, logout) | `KeyProvider` + `SignatureProvider` | ML-DSA-44/65/87, SLH-DSA-SHA2-128s/SHAKE-128s (+ experimental level 5), draft-07 composites | JDK (ML-DSA), BC (SLH-DSA, ML-DSA with context for composites) |
| JWKS (`/certs`), thumbprint | core patch | `kty: AKP` | RFC 9964 / RFC 7638 |
| `private_key_jwt`, signed request objects, DPoP | `ClientSignatureVerifierProvider` | same | same |
| OIDC brokering | `SignatureProvider` | same | same |
| Client policies | executors | "PQ required", "hybrid required" | — |
| JWE (ID token, userinfo, JARM, request object) | `CekManagementProvider` + `JWEAlgorithmProviderLocator` | `HPKE-8-KE`, `HPKE-9-KE`, `HPKE-10-KE`, `HPKE-12-KE`, `HPKE-13-KE`; integrated mode `HPKE-8/9/10/12/13` as a library; experimental FrodoKEM-976/1344 (`HPKE-X-FRODO*-KE`) | In-house HPKE glue (one-stage key schedule of hpke-hpke-06, QSF hybrids of hpke-pq-05 / concrete-hybrid-kems) on BC's ML-KEM, X-Wing, P-256/P-384, SHAKE256 and SHA3-256, and the JDK's AES-GCM ([ADR 0011](../architecture/0011-jwe-hpke-implementation.md)) |
| SAML (XMLDSig) | saml-core patch + Santuario | ML-DSA-44/65/87, SLH-DSA | draft-eastlake-11 URIs |
| WebAuthn | standalone SPI `pqc-webauthn` (authenticator, required action, credential type) | ML-DSA-44/65/87 (COSE -48/-49/-50) | WebAuthn L3 ceremonies written from the specification, JDK ML-DSA, Jackson 2 CBOR ([ADR 0003](../architecture/0003-webauthn-outside-core.md)) |
| TLS | JDK 25.0.5 / Envoy 1.40 / Envoy Gateway | X25519MLKEM768 (JDK, BoringSSL), MLKEM1024 (BoringSSL); no SecP384r1MLKEM1024 | JDK, BoringSSL |
| Password hashing, HMAC, AES | unchanged | PBKDF2-SHA512 / Argon2, HS512, AES-256 | Already resistant (Grover → 128 effective bits for 256 bits) |

### 5.2 Defaults

- **Signature**: composite `ML-DSA-87-ES384`. Level 5 (CNSA 2.0 for the PQ part), hybrid (ANSSI/BSI/ECCG), and secure
  as long as either component holds.
- **Encryption**: `HPKE-10-KE` (ML-KEM-1024 + P-384, Key Encryption mode).
- **Alternative outside structured lattices**: SLH-DSA for signatures, FrodoKEM-1344 for encryption.

### 5.3 Non-standard identifiers

| Identifier | Meaning | Reason |
|---|---|---|
| `SLH-DSA-SHA2-256s`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f`… | Level 5 SLH-DSA, construction of draft cose-sphincs-plus-11 | The draft only covers level 1. |
| `HPKE-X-FRODO976-AES-KE`, `HPKE-X-FRODO976-SHAKE-KE`, `HPKE-X-FRODO1344-AES-KE`, `HPKE-X-FRODO1344-SHAKE-KE` | JOSE HPKE (Key Encryption mode) with a FrodoKEM KEM, private kem_id `0xFF00`–`0xFF03` ([ADR 0012](../architecture/0012-jwe-frodokem.md)) | No IETF identifier. |

These identifiers are **not interoperable** and can be disabled; they are flagged as experimental in the console
(provider name) and in the documentation.

## 6. What cannot be done with SPIs alone

Observed in the Keycloak 26.8.2 code:

| Limitation | Effect | Handling |
|---|---|---|
| `JWSHeader.alg` is deserialized into the enum `org.keycloak.jose.jws.Algorithm` | Keycloak cannot read back any token whose `alg` is not in the enum (userinfo, introspection, refresh, logout, DPoP…) | Core patch 0001 |
| `JWKSServerUtils.toJwk`, `JWKSUtils` (thumbprint), `JavaAlgorithm`, `KeyWrapper` ignore AKP | Keys missing from the JWKS, `kid` and `jkt` cannot be computed | Core patch 0002 |
| `JWERegistry` only knows the static map of the `CryptoProvider`; `JWEHeader` has no `ek` | A JWE `alg` cannot be added | Core patch 0003 |
| `saml-core SignatureAlgorithm` is an enum; JSR-105 rejects unknown URIs | An XML signature method cannot be added | Core patch 0004 (native Santuario API, ADR 0004) |
| `CertificateUtilsProvider` can only sign with RSA/EC/EdDSA | No self-signed ML-DSA certificate | Core patch 0005 |
| webauthn4j 0.30.3, hard-coded COSE mapping; webauthn4j ≥ 0.31 requires Jackson 3, absent from 26.8.2 | No ML-DSA in the native WebAuthn policy | **No patch**: standalone PQ WebAuthn SPI (ADR 0003) |

Details and build: [`keycloak-patches/README.md`](../../keycloak-patches/README.md),
[ADR 0002](../architecture/0002-minimal-core-patches.md).

Upstream: the ML-DSA PR keycloak/keycloak#54018 was closed without merge on 2026-11-12; epic #43690 targets
Keycloak 27. The patches are written to be proposed as separate PRs.

## 7. Sources

- NSA, press release of 2026-12-02: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/
- NIST IR 8547: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- CNSA 2.0 FAQ: https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF
- JEP 452, 496, 497, 510, 527: https://openjdk.org/jeps/
- BouncyCastle 1.86 / 1.87: https://www.bouncycastle.org/resources/
- webauthn4j 0.32.0: https://github.com/webauthn4j/webauthn4j/releases/tag/0.32.0.RELEASE
- RFC 9964, 10073, 9881, 9909, 9935, 10024: https://www.rfc-editor.org/
- Drafts: https://datatracker.ietf.org/doc/ (draft-ietf-jose-pq-composite-sigs-07, draft-ietf-jose-hpke-encrypt-22,
  draft-ietf-jose-hpke-pq-pqt-02, draft-ietf-hpke-hpke-05, draft-ietf-hpke-pq-05, draft-ietf-cose-sphincs-plus-11,
  draft-ietf-cose-pqc-kem-01, draft-eastlake-rfc9231bis-xmlsec-uris-11, draft-ietf-tls-mldsa-05)
- Keycloak: epic https://github.com/keycloak/keycloak/issues/43690, PR https://github.com/keycloak/keycloak/pull/54018
- Envoy 1.40.0: https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0
