# ADR 0001 — Runtime : Keycloak 26.8.2 sur JDK 25

- Statut : accepté
- Date : 2026-12-04

## Contexte

L'image officielle `quay.io/keycloak/keycloak:26.8.2` embarque OpenJDK 21.0.13. Le JDK 21 ne fournit ni ML-DSA ni ML-KEM
(JEP 496/497, JDK 24) ni l'échange de clés hybride TLS 1.3 (JEP 527, JDK 27, rétroporté en 25.0.5).
Keycloak 26.x supporte officiellement JDK 17, 21 et 25.

## Décision

- L'image `please-open-it/keycloak-pqc:26.8.2` copie `/opt/keycloak` de l'image officielle sur `eclipse-temurin:25-jre`
  (25.0.5.1 au 2026-12-04).
- Les providers sont compilés en `release 21` : ils utilisent `javax.crypto.KEM` (JDK 21) et atteignent ML-DSA / ML-KEM
  par leur nom JCA, sans dépendance de compilation aux API JDK 24+.
- BouncyCastle n'est jamais embarqué dans nos jars : on utilise `bcprov-jdk18on` 1.86, déjà présent dans la distribution.
  Ordre de préférence : provider natif du JDK, puis BouncyCastle pour ce que le JDK ne fournit pas.
- Le mode FIPS n'est pas couvert (image FIPS restée sur JDK 21, périmètre PQC validé de BC-FJA non confirmé).

## Conséquences

- La base Ubuntu remplace UBI 9 ; l'utilisateur non-root est l'UID 1000.
- La mise à jour de l'image suit deux flux : tag Keycloak et mises à jour CPU du JDK 25.
- BouncyCastle 1.87 (2026-11-11) n'est pas utilisé : 1.86 couvre ML-DSA, SLH-DSA, composites, ML-KEM, X-Wing, FrodoKEM et HPKE.
