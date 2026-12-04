# ADR 0009 — Signatures composites en JOSE : clés, `at_hash`, certificats, défaut du projet

- Statut : accepté
- Date : 2026-12-05
- Complète l'ADR 0006 (primitive BouncyCastle)

## Décisions

1. **Algorithmes.** Les cinq identifiants de draft-ietf-jose-pq-composite-sigs-07 :
   - `ML-DSA-44-ES256` ;
   - `ML-DSA-65-ES256` ;
   - `ML-DSA-65-ES384` ;
   - `ML-DSA-87-ES384`, **défaut du projet** (catégorie 5, P-384, cohérent avec CNSA 2.0 pendant la transition) ;
   - `ML-DSA-44-Ed25519`.
2. **Clés.**
   - `priv` = graine ML-DSA (32 o) ‖ clé classique : `ECPrivateKey` RFC 5915 de forme fixe, ou graine Ed25519.
   - `pub` = clé publique ML-DSA ‖ point EC non compressé, ou clé Ed25519.
   - À l'import, `pub` est **recalculé** à partir de `priv` (KeyGen ML-DSA, Q = d·G, clé publique Ed25519). Le scalaire
     EC doit être dans [1, n-1] et la courbe de l'`ECPrivateKey` doit correspondre à l'algorithme. Un JWK qui associe la
     clé privée de l'un à la clé publique d'un autre est refusé.
3. **Vérification « tout ou rien ».** La signature composite n'est valide que si les deux composantes le sont. Un JWS
   dont la composante classique a été retirée (repli vers ML-DSA seul) est refusé, ce que testent les tests unitaires
   et e2e (`userinfo` → 401, `private_key_jwt` refusé). La composante ML-DSA signe `M'` avec `ctx = Label`. Une signature
   ML-DSA pure de la même clé n'est donc jamais une composante valide (séparation de domaine).
4. **`at_hash` / `c_hash`.** Hash de la composante classique, comme pour les tokens ES256, ES384 et EdDSA :
   - SHA-256 : `*-ES256` ;
   - SHA-384 : `*-ES384` ;
   - SHA-512 : `*-Ed25519`.
5. **Certificats.** Les providers `pqc-keys` signent eux-mêmes leurs certificats auto-signés avec BouncyCastle PKIX,
   sous l'algorithme de la clé (ML-DSA, SLH-DSA ou composite, RFC 9881 / 9909 / 10073). Le patch core 0005 ne couvrait
   pas les composites et n'est plus sur ce chemin. Il reste dans la série pour les chemins natifs de Keycloak qui
   appelleraient `CertificateUtilsProvider` avec une clé PQ, et c'est un candidat au retrait.
6. **Vérification indépendante.** Les tests e2e vérifient les tokens avec une implémentation Node écrite d'après le
   draft (`e2e/lib/pq.js` : noble ML-DSA avec contexte + `node:crypto`). Elle est elle-même validée par les vecteurs
   A.1 (`05-composite-vectors`).

## Conséquences

- Taille : un token `ML-DSA-87-ES384` porte une signature d'environ 4,7 Ko, soit environ 6,3 Ko en base64url.
  C'est à peine plus qu'en ML-DSA-87 seul.
- Le draft peut encore évoluer (labels, préfixe). Les vecteurs de test en garderont la trace.
