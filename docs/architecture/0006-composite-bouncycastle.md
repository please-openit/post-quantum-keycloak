# ADR 0006 — Signatures composites : primitive BouncyCastle 1.86, validée par les vecteurs du draft

- Statut : accepté
- Date : 2026-12-05

## Contexte

draft-ietf-jose-pq-composite-sigs-07 reprend la construction de RFC 10073 :

- représentant de message `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M)` ;
- ML-DSA avec `ctx = Label` ;
- signature classique sur `M'` ;
- concaténation des deux signatures.

BouncyCastle 1.86 expose ces composites comme algorithmes JCA (`MLDSA87-ECDSA-P384-SHA512`, etc.).

## Vérification

Les cinq vecteurs JOSE de l'annexe A.1 du draft-07 ont été vérifiés avec `Signature.getInstance(<nom BC>, "BC")`,
clé publique `raw_composite_public_key` encapsulée dans un SPKI à l'OID RFC 10073 :

| JOSE `alg` | Algorithme BC | OID | Vérification |
|---|---|---|---|
| ML-DSA-44-ES256 | MLDSA44-ECDSA-P256-SHA256 | 1.3.6.1.5.5.7.6.40 | OK |
| ML-DSA-44-Ed25519 | MLDSA44-Ed25519-SHA512 | 1.3.6.1.5.5.7.6.39 | OK |
| ML-DSA-65-ES256 | MLDSA65-ECDSA-P256-SHA512 | 1.3.6.1.5.5.7.6.45 | OK |
| ML-DSA-65-ES384 | MLDSA65-ECDSA-P384-SHA512 | 1.3.6.1.5.5.7.6.46 | OK |
| ML-DSA-87-ES384 | MLDSA87-ECDSA-P384-SHA512 | 1.3.6.1.5.5.7.6.49 | OK |

## Décision

Les composites relèvent du **niveau 2** (bibliothèque) : aucune colle cryptographique de notre part. Notre code se
limite à l'encodage JOSE :

- `pub` = clé composite brute ;
- `priv` = graine ML-DSA ‖ clé privée classique, au format RFC 10073 ;
- correspondance entre `alg` JOSE et nom BC.

Les vecteurs du draft restent des tests de non-régression du module.

## Conséquences

- Dépendance au suivi du draft par BouncyCastle : une évolution de préfixe ou de label serait détectée par les vecteurs.
- Le JDK ne fournit pas de composite. Il n'y a pas de chemin natif.
