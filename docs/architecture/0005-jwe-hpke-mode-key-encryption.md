# ADR 0005 — JWE HPKE : mode Key Encryption dans Keycloak, mode intégré en bibliothèque

- Statut : accepté ; mise en œuvre précisée par l'[ADR 0011](0011-jwe-hpke-implementation.md)
- Date : 2026-12-05

## Contexte

draft-ietf-jose-hpke-encrypt-22 définit deux modes :

- **intégré** (`alg: HPKE-n`, `enc` absent) : HPKE chiffre directement le contenu ;
- **Key Encryption** (`alg: HPKE-n-KE`, `enc: A256GCM`…) : HPKE chiffre la CEK, et l'en-tête `ek` porte la clé encapsulée.

Le modèle JWE de Keycloak (`JWE`, `JWERegistry`) sépare toujours gestion de clé (`alg`) et chiffrement de contenu
(`enc`). Le mode intégré n'y entre pas sans réécrire `JWE`.

## Décision

- Keycloak (ID token, userinfo, JARM, request object) n'expose que les variantes `-KE`, via le SPI
  `JWEAlgorithmProviderLocator` (patch 0003) et l'en-tête générique `ek`.
- Le mode intégré est implémenté et testé dans `pqc-common`, pour les clients Java, mais n'est pas branché dans Keycloak.
- La primitive HPKE est celle de BouncyCastle quand elle couvre la suite. Sinon, la colle HPKE (draft-ietf-hpke-hpke-05,
  KDF SHAKE256 à une étape) est écrite par nous au-dessus des KEM et KDF du JDK et de BC, et validée par des vecteurs
  de test tiers.

## Conséquences

- Clients compatibles : bibliothèques implémentant `HPKE-n-KE` (vérifié en e2e avec une implémentation Node
  indépendante).
- La colle HPKE éventuelle est un point d'audit (key schedule, nonce, `info`).
