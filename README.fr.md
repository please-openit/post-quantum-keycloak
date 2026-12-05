# Keycloak post-quantique

[English](README.md) | **Français**

Extensions Keycloak (SPI + patchs core minimaux) qui ajoutent la cryptographie post-quantique à Keycloak 26.8.2 :
signatures ML-DSA, SLH-DSA et composites, chiffrement JWE par KEM (ML-KEM, X-Wing, FrodoKEM), SAML, WebAuthn et TLS hybride.

Projet please-open.it pour l'offre Keycloak managée de Clever Cloud.

Présentation, chiffres et retours d'expérience : article
[Keycloak post-quantique](https://blog.please-open.it/fr/posts/keycloak-post-quantum/)
([version anglaise](https://blog.please-open.it/posts/keycloak-post-quantum/)).

## Prérequis

- JDK 21+ et Maven 3.9 pour compiler (le runtime de l'image est JDK 25.0.5)
- Docker (compose v2)
- Node.js 22+ (OpenSSL ≥ 3.5 intégré, pour ML-DSA et SLH-DSA) pour les tests end-to-end (Puppeteer) ; les tests FrodoKEM appellent aussi `javac`/`java` et le jar BouncyCastle du dépôt Maven local (`BCPROV_JAR` pour un autre chemin), les tests SAML et TLS le CLI `openssl` ≥ 3.5 (`OPENSSL` pour un autre chemin) ; la démonstration Envoy Gateway demande kind, kubectl et helm

## Démarrage rapide

```bash
make test        # tests unitaires, image Docker, stack compose, tests e2e
```

Étapes séparées :

```bash
make image       # construit please-open-it/keycloak-pqc:26.8.2
make up          # postgres + keycloak sur http://localhost:8080 (admin/admin, valeurs de test)
make e2e         # suite Puppeteer
make bench       # latences et tailles sur le JDK de l'image (docs/benchmarks/results.md)
make k8s-up k8s-e2e  # Envoy Gateway sur kind, TLS hybride sur https://localhost:10443 (kind, kubectl, helm)
make down
```

## Organisation

La documentation du dépôt (`docs/`, `keycloak-patches/README.md`) est rédigée en anglais.

| Dossier | Rôle |
|---|---|
| `docs/state-of-the-art/` | État de l'art PQC pour Java/Keycloak |
| `docs/architecture/` | Décisions d'architecture (ADR) |
| `keycloak-patches/` | Patchs core Keycloak 26.8.2 et construction des jars de remplacement |
| `pqc-common/` | Registre des algorithmes PQ, encodages (AKP, graines), sélection JDK → BouncyCastle |
| `pqc-keys/` | Providers de clés de realm (`ml-dsa-*`, `slh-dsa-*`, `composite-*` : générées ou importées ; `hpke-generated` pour le chiffrement) |
| `pqc-jws/` | Providers de signature JWS et vérifieurs de signatures client |
| `pqc-jwe/` | Gestion de clé JWE HPKE (`HPKE-8/9/10/12/13-KE`, FrodoKEM expérimental `HPKE-X-FRODO*-KE`) : providers de CEK et locator de déchiffrement |
| `pqc-clientpolicy/` | Executor de politique client `pqc-signature-algorithm` (algorithmes PQ obligatoires) |
| `pqc-webauthn/` | Passkeys ML-DSA : action requise `pqc-webauthn-register`, authenticator `pqc-webauthn-authenticator`, credential `webauthn-pqc` |
| `docs/guides/` | Guides d'exploitation ([ML-DSA](docs/guides/signatures-ml-dsa.md), [SLH-DSA](docs/guides/signatures-slh-dsa.md), [composites](docs/guides/signatures-composite.md), [migration](docs/guides/post-quantum-migration.md), [fédération et DPoP](docs/guides/federation-dpop.md), [JWE HPKE](docs/guides/jwe-hpke.md), [SAML](docs/guides/saml.md), [passkeys PQ](docs/guides/webauthn-pqc.md), [TLS hybride](docs/guides/hybrid-tls.md)) |
| `pqc-bench/` | Mesures de latence et de taille (`make bench`), hors distribution ; analyse dans [docs/benchmarks](docs/benchmarks/README.md) |
| `pqc-dist/` | Assemblage des providers et image Docker |
| `deploy/` | docker compose (Keycloak HTTPS :8443, Envoy :9443/:9444), Envoy Gateway sur kind (`deploy/k8s/`) |
| `e2e/` | Tests de bout en bout (Puppeteer, vérification indépendante des tokens en JavaScript) |

## Algorithmes disponibles

| Surface | Algorithmes | Référence |
|---|---|---|
| Signature des tokens (JWS), `private_key_jwt`, request objects | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | RFC 9964, [ADR 0007](docs/architecture/0007-ml-dsa-jose.md) |
| idem — **défaut du projet** | Composites `ML-DSA-87-ES384`, `ML-DSA-65-ES384`, `ML-DSA-65-ES256`, `ML-DSA-44-ES256`, `ML-DSA-44-Ed25519` | draft-ietf-jose-pq-composite-sigs-07, [ADR 0009](docs/architecture/0009-composite-jose.md) |
| idem | `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` ; expérimental : `SLH-DSA-SHA2-256s`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f` | draft-ietf-cose-sphincs-plus-11, [ADR 0008](docs/architecture/0008-slh-dsa-jose.md) |
| Politique client | Executor `pqc-signature-algorithm` : familles autorisées, défaut, contrôle à l'exécution | [ADR 0010](docs/architecture/0010-dual-key-and-client-policy.md), [exemple](docs/examples/client-policies-pqc.json) |
| Brokering OIDC, DPoP | Tous les algorithmes de signature ci-dessus (ID tokens amont, `private_key_jwt` du broker, preuves DPoP) | RFC 9449, [guide](docs/guides/federation-dpop.md) |
| Chiffrement JWE (ID token, userinfo, JARM, request object) | `HPKE-10-KE` (**défaut**, ML-KEM-1024 + P-384), `HPKE-8-KE`, `HPKE-9-KE` (X-Wing), `HPKE-12-KE`, `HPKE-13-KE` ; clés de realm `hpke-generated` | draft-ietf-jose-hpke-encrypt-22, draft-ietf-jose-hpke-pq-pqt-02, [ADR 0011](docs/architecture/0011-jwe-hpke-implementation.md) |
| SAML 2.0 (**expérimental**) : réponses, assertions, métadonnées, `AuthnRequest` signées par le SP | `MLDSA_44/65/87`, `SLHDSA_SHA2_128S`, `SLHDSA_SHAKE_128S` ; niveau 5 `SLHDSA_*_256S/F` | draft-eastlake-rfc9231bis-xmlsec-uris-11, [ADR 0004](docs/architecture/0004-saml-native-santuario-api.md), [guide](docs/guides/saml.md) |
| WebAuthn (**expérimental**) : passkeys | ML-DSA-44/65/87 (COSE -48/-49/-50), attestation `none` / `packed` auto-attestée | draft-ietf-cose-dilithium, WebAuthn L3, [ADR 0003](docs/architecture/0003-webauthn-outside-core.md), [guide](docs/guides/webauthn-pqc.md) |
| Chiffrement JWE hors réseaux structurés (**expérimental**) | `HPKE-X-FRODO976-AES-KE`, `HPKE-X-FRODO976-SHAKE-KE`, `HPKE-X-FRODO1344-AES-KE`, `HPKE-X-FRODO1344-SHAKE-KE` (FrodoKEM, identifiants privés) | [ADR 0012](docs/architecture/0012-jwe-frodokem.md) |
| TLS 1.3 (échange de clés) | `X25519MLKEM768` (Keycloak/JDK 25.0.5, Envoy), `MLKEM1024` seul (Envoy, profil CNSA 2.0) ; certificats ECDSA P-384 | RFC 10024, [guide](docs/guides/hybrid-tls.md) |

Le développement de `pqc-*` suppose les jars patchés installés localement : lancer `make patches` une fois avant `make build`.

## Image

`pqc-dist/src/docker/Dockerfile` copie la distribution officielle `quay.io/keycloak/keycloak:26.8.2` sur
`eclipse-temurin:25-jre`, ajoute les jars core patchés (`lib-overlay/`) et les providers, puis lance `kc.sh build`.
Voir [ADR 0001](docs/architecture/0001-runtime-jdk25.md).
