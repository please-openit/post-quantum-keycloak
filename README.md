# Keycloak post-quantique

Extensions Keycloak (SPI + patchs core minimaux) qui ajoutent la cryptographie post-quantique à Keycloak 26.8.2 :
signatures ML-DSA, SLH-DSA et composites, chiffrement JWE par KEM (ML-KEM, X-Wing, FrodoKEM), SAML, WebAuthn et TLS hybride.

Projet please-open.it pour l'offre Keycloak managée de Clever Cloud.

## Prérequis

- JDK 21+ et Maven 3.9 pour compiler (le runtime de l'image est JDK 25.0.5)
- Docker (compose v2)
- Node.js 22+ pour les tests end-to-end (Puppeteer)

## Démarrage rapide

```bash
make test        # tests unitaires, image Docker, stack compose, tests e2e
```

Étapes séparées :

```bash
make image       # construit please-open-it/keycloak-pqc:26.8.2
make up          # postgres + keycloak sur http://localhost:8080 (admin/admin, valeurs de test)
make e2e         # suite Puppeteer
make down
```

## Organisation

| Dossier | Rôle |
|---|---|
| `docs/state-of-the-art/` | État de l'art PQC pour Java/Keycloak |
| `docs/architecture/` | Décisions d'architecture (ADR) |
| `keycloak-patches/` | Patchs core Keycloak 26.8.2 et construction des jars de remplacement |
| `pqc-*` | Modules SPI |
| `pqc-dist/` | Assemblage des providers et image Docker |
| `deploy/` | docker compose, Envoy, Envoy Gateway |
| `e2e/` | Tests de bout en bout (Puppeteer, vérification indépendante des tokens en JavaScript) |

## Image

`pqc-dist/src/docker/Dockerfile` copie la distribution officielle `quay.io/keycloak/keycloak:26.8.2` sur
`eclipse-temurin:25-jre`, ajoute les jars core patchés (`lib-overlay/`) et les providers, puis lance `kc.sh build`.
Voir [ADR 0001](docs/architecture/0001-runtime-jdk25.md).
