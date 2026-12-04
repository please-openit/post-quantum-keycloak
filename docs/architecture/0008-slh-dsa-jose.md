# ADR 0008 — SLH-DSA en JOSE : niveau 1 du draft, niveau 5 expérimental

- Statut : accepté
- Date : 2026-12-05

## Contexte

SLH-DSA (FIPS 205) repose uniquement sur des fonctions de hachage. C'est l'alternative recommandée quand la confiance
dans les réseaux structurés baisse (CIRG, 2026-11-30).

draft-ietf-cose-sphincs-plus-11 enregistre deux identifiants JOSE, `SLH-DSA-SHA2-128s` et `SLH-DSA-SHAKE-128s` :

- `kty: AKP` ;
- `pub` = PK.seed ‖ PK.root (32 octets) ;
- `priv` = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root (64 octets) ;
- contexte vide.

Le JDK ne fournit pas SLH-DSA.

## Décisions

1. **Primitive.** BouncyCastle 1.86 (niveau 2) : `Signature` JCA `SLH-DSA-*`, signature « hedged » (aléa à chaque
   signature, autorisée par le draft §6.4).
2. **Validation des clés privées.** PK.root est recalculé à partir de SK.seed et PK.seed (`SLH-DSA.KeyGen_internal`)
   et comparé en temps constant à la valeur fournie (draft §6.2, FIPS 205 §3.1). La dérivation est validée par les
   deux exemples JOSE du draft, que BouncyCastle et `@noble/post-quantum` reproduisent tous deux.
3. **Niveau 5.** `SLH-DSA-SHA2-256s`, `SLH-DSA-SHAKE-256s` et `SLH-DSA-SHAKE-256f` sont exposés sous des identifiants
   **expérimentaux** construits comme ceux du draft (`PqAlgorithm.registered() == false`). Pas d'interopérabilité
   garantie.
4. **Codec AKP.** Le cœur de Keycloak (patch 0002) ne connaît que ML-DSA. `PqAkpKeyCodec` (ServiceLoader) lui fournit
   l'encodage `pub` des clés SLH-DSA pour le JWKS, les JWK clients et les thumbprints.
5. **`at_hash`.** SHA-256 au niveau 1, SHA-512 au niveau 5 (même règle que l'ADR 0007).

## Mesures (Apple M-series, BC 1.86, JDK 24)

| Algorithme | Signature | Signer | Vérifier | Access token (caractères) |
|---|---|---|---|---|
| SLH-DSA-SHA2-128s / SHAKE-128s | 7 856 o | ~0,42 s | < 1 ms | ~11 000 |
| SLH-DSA-SHA2-256s / SHAKE-256s | 29 792 o | ~0,7 s | ~1 ms | ~40 700 |
| SLH-DSA-SHAKE-256f | 49 856 o | ~70 ms | ~1 ms | ~67 500 |

## Conséquences

- **Débit.** Une connexion signe l'ID token et l'access token. En variante `s`, cela représente près d'une seconde de
  CPU par connexion. SLH-DSA convient aux clés racines et aux usages à faible volume, ou en double signature
  (stratégie double clé). Il ne convient pas comme algorithme par défaut d'un realm à fort trafic.
- **Taille.** Au-delà de 64 Kio, un en-tête `Authorization` est rejeté en **431** par Keycloak (Quarkus). Les tokens
  SLH-DSA-SHAKE-256f dépassent cette limite, ce que vérifie le test e2e. Deux contournements :
  - passer le token dans le corps (RFC 6750 §2.2) ;
  - relever `quarkus.http.limits.max-header-size` et les limites des proxys.
