# Post-quantum Keycloak

**English** | [Français](README.fr.md)

Keycloak extensions (SPIs + minimal core patches) that add post-quantum cryptography to Keycloak 26.8.2: ML-DSA,
SLH-DSA and composite signatures, KEM-based JWE encryption (ML-KEM, X-Wing, FrodoKEM), SAML, WebAuthn and hybrid TLS.

A please-open.it project for the managed Keycloak offer of Clever Cloud.

Overview, figures and lessons learned: blog article
[Post-quantum Keycloak](https://blog.please-open.it/posts/keycloak-post-quantum/)
([French version](https://blog.please-open.it/fr/posts/keycloak-post-quantum/)).

## Prerequisites

- JDK 21+ and Maven 3.9 to build (the image runtime is JDK 25.0.5)
- Docker (compose v2)
- Node.js 22+ (with OpenSSL ≥ 3.5 built in, for ML-DSA and SLH-DSA) for the end-to-end tests (Puppeteer); the FrodoKEM
  tests also call `javac`/`java` and the BouncyCastle jar of the local Maven repository (`BCPROV_JAR` for another
  path), the SAML and TLS tests call the `openssl` ≥ 3.5 CLI (`OPENSSL` for another path); the Envoy Gateway demo needs
  kind, kubectl and helm

## Quick start

```bash
make test        # unit tests, Docker image, compose stack, e2e tests
```

Separate steps:

```bash
make image       # builds please-open-it/keycloak-pqc:26.8.2
make up          # postgres + keycloak on http://localhost:8080 (admin/admin, test values)
make e2e         # Puppeteer suite
make bench       # latencies and sizes on the image JDK (docs/benchmarks/results.md)
make k8s-up k8s-e2e  # Envoy Gateway on kind, hybrid TLS on https://localhost:10443 (kind, kubectl, helm)
make down
```

## Layout

| Directory | Role |
|---|---|
| `docs/state-of-the-art/` | [State of the art](docs/state-of-the-art/README.md) of PQC for Java/Keycloak |
| `docs/architecture/` | Architecture decision records (ADR) |
| `keycloak-patches/` | Keycloak 26.8.2 [core patches](keycloak-patches/README.md) and build of the replacement jars |
| `pqc-common/` | PQ algorithm registry, encodings (AKP, seeds), JDK → BouncyCastle provider selection |
| `pqc-keys/` | Realm key providers (`ml-dsa-*`, `slh-dsa-*`, `composite-*`: generated or imported; `hpke-generated` for encryption) |
| `pqc-jws/` | JWS signature providers and client signature verifiers |
| `pqc-jwe/` | JWE HPKE key management (`HPKE-8/9/10/12/13-KE`, experimental FrodoKEM `HPKE-X-FRODO*-KE`): CEK providers and decryption locator |
| `pqc-clientpolicy/` | `pqc-signature-algorithm` client policy executor (PQ algorithms required) |
| `pqc-webauthn/` | ML-DSA passkeys: `pqc-webauthn-register` required action, `pqc-webauthn-authenticator` authenticator, `webauthn-pqc` credential |
| `docs/guides/` | Operation guides ([ML-DSA](docs/guides/signatures-ml-dsa.md), [SLH-DSA](docs/guides/signatures-slh-dsa.md), [composites](docs/guides/signatures-composite.md), [migration](docs/guides/post-quantum-migration.md), [federation and DPoP](docs/guides/federation-dpop.md), [JWE HPKE](docs/guides/jwe-hpke.md), [SAML](docs/guides/saml.md), [PQ passkeys](docs/guides/webauthn-pqc.md), [hybrid TLS](docs/guides/hybrid-tls.md)) |
| `pqc-bench/` | Latency and size measurements (`make bench`), not part of the distribution; analysis in [docs/benchmarks](docs/benchmarks/README.md) |
| `pqc-dist/` | Provider assembly and Docker image |
| `deploy/` | docker compose (Keycloak HTTPS :8443, Envoy :9443/:9444), Envoy Gateway on kind (`deploy/k8s/`) |
| `e2e/` | End-to-end tests (Puppeteer, independent verification of tokens in JavaScript) |

## Available algorithms

| Surface | Algorithms | Reference |
|---|---|---|
| Token signatures (JWS), `private_key_jwt`, request objects | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | RFC 9964, [ADR 0007](docs/architecture/0007-ml-dsa-jose.md) |
| same — **project default** | Composites `ML-DSA-87-ES384`, `ML-DSA-65-ES384`, `ML-DSA-65-ES256`, `ML-DSA-44-ES256`, `ML-DSA-44-Ed25519` | draft-ietf-jose-pq-composite-sigs-07, [ADR 0009](docs/architecture/0009-composite-jose.md) |
| same | `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s`; experimental: `SLH-DSA-SHA2-256s`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f` | draft-ietf-cose-sphincs-plus-11, [ADR 0008](docs/architecture/0008-slh-dsa-jose.md) |
| Client policy | `pqc-signature-algorithm` executor: allowed families, default, runtime enforcement | [ADR 0010](docs/architecture/0010-dual-key-and-client-policy.md), [example](docs/examples/client-policies-pqc.json) |
| OIDC brokering, DPoP | Every signature algorithm above (upstream ID tokens, broker `private_key_jwt`, DPoP proofs) | RFC 9449, [guide](docs/guides/federation-dpop.md) |
| JWE encryption (ID token, userinfo, JARM, request object) | `HPKE-10-KE` (**default**, ML-KEM-1024 + P-384), `HPKE-8-KE`, `HPKE-9-KE` (X-Wing), `HPKE-12-KE`, `HPKE-13-KE`; `hpke-generated` realm keys | draft-ietf-jose-hpke-encrypt-22, draft-ietf-jose-hpke-pq-pqt-02, [ADR 0011](docs/architecture/0011-jwe-hpke-implementation.md) |
| SAML 2.0 (**experimental**): responses, assertions, metadata, `AuthnRequest`s signed by the SP | `MLDSA_44/65/87`, `SLHDSA_SHA2_128S`, `SLHDSA_SHAKE_128S`; level 5 `SLHDSA_*_256S/F` | draft-eastlake-rfc9231bis-xmlsec-uris-11, [ADR 0004](docs/architecture/0004-saml-native-santuario-api.md), [guide](docs/guides/saml.md) |
| WebAuthn (**experimental**): passkeys | ML-DSA-44/65/87 (COSE -48/-49/-50), `none` / self-attested `packed` attestation | draft-ietf-cose-dilithium, WebAuthn L3, [ADR 0003](docs/architecture/0003-webauthn-outside-core.md), [guide](docs/guides/webauthn-pqc.md) |
| JWE encryption outside structured lattices (**experimental**) | `HPKE-X-FRODO976-AES-KE`, `HPKE-X-FRODO976-SHAKE-KE`, `HPKE-X-FRODO1344-AES-KE`, `HPKE-X-FRODO1344-SHAKE-KE` (FrodoKEM, private identifiers) | [ADR 0012](docs/architecture/0012-jwe-frodokem.md) |
| TLS 1.3 (key exchange) | `X25519MLKEM768` (Keycloak/JDK 25.0.5, Envoy), `MLKEM1024` alone (Envoy, CNSA 2.0 profile); ECDSA P-384 certificates | RFC 10024, [guide](docs/guides/hybrid-tls.md) |

Developing the `pqc-*` modules requires the patched jars installed locally: run `make patches` once before
`make build`.

## Image

`pqc-dist/src/docker/Dockerfile` copies the official `quay.io/keycloak/keycloak:26.8.2` distribution onto
`eclipse-temurin:25-jre`, adds the patched core jars (`lib-overlay/`) and the providers, then runs `kc.sh build`.
See [ADR 0001](docs/architecture/0001-runtime-jdk25.md).
