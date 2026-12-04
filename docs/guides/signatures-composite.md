# Guide : signatures composites (hybrides) ML-DSA + ECDSA/EdDSA

Une signature composite associe ML-DSA et un algorithme classique dans une seule signature JWS. Elle reste sûre tant
que **l'un des deux** algorithmes résiste. C'est la stratégie recommandée pendant la transition, et le **défaut du
projet** (`ML-DSA-87-ES384`). Voir [ADR 0006](../architecture/0006-composite-bouncycastle.md) et
[ADR 0009](../architecture/0009-composite-jose.md).

## Algorithmes (draft-ietf-jose-pq-composite-sigs-07)

| `alg` | ML-DSA | Classique | Pré-hash | `at_hash` | Signature max |
|---|---|---|---|---|---|
| `ML-DSA-44-ES256` | 44 | ECDSA P-256 | SHA-256 | SHA-256 | 2 492 o |
| `ML-DSA-65-ES256` | 65 | ECDSA P-256 | SHA-512 | SHA-256 | 3 381 o |
| `ML-DSA-65-ES384` | 65 | ECDSA P-384 | SHA-512 | SHA-384 | 3 413 o |
| `ML-DSA-87-ES384` | 87 | ECDSA P-384 | SHA-512 | SHA-384 | 4 731 o |
| `ML-DSA-44-Ed25519` | 44 | Ed25519 | SHA-512 | SHA-512 | 2 484 o |

## Mise en œuvre

Les étapes sont les mêmes que pour ML-DSA ([guide](signatures-ml-dsa.md)), avec ces providers :

- `composite-generated` : paramètre *Algorithm* ; `ML-DSA-87-ES384` par défaut ;
- `composite-imported` : JWK privé AKP, `priv` = graine ML-DSA ‖ `ECPrivateKey` (RFC 5915) ou graine Ed25519.
  `pub` est recalculé et comparé.

Clients `private_key_jwt` : JWK `kty: AKP`, `alg` composite. Les deux composantes sont vérifiées.

## Pour les RP

Pour vérifier un token composite, il faut :

1. séparer la signature : les `N` premiers octets sont la signature ML-DSA (2 420, 3 309 ou 4 627 o), le reste est la
   signature classique (DER pour ECDSA) ;
2. calculer `M' = "CompositeAlgorithmSignatures2025" ‖ Label ‖ 0x00 ‖ PH(entrée de signature JWS)` ;
3. vérifier ML-DSA sur `M'` avec `ctx = Label`, et la signature classique sur `M'`. **Les deux** doivent réussir.

Implémentation de référence dans les tests : `e2e/lib/pq.js` (`compositeVerify`). BouncyCastle ≥ 1.86 :
`Signature.getInstance("MLDSA87-ECDSA-P384-SHA512")`.

## Tests

- Unitaires (`CompositeTest`) :
  - vecteurs A.1 du draft (clé, signature, vérification) ;
  - retrait ou altération de l'une des composantes ;
  - signature ML-DSA pure de la même clé ;
  - JWK avec un `pub` étranger ;
  - scalaire EC nul, courbe incorrecte.
- e2e :
  - `05-composite-vectors` : l'implémentation Node face aux vecteurs ;
  - `12-composite` : les 5 algorithmes en login navigateur, `at_hash`, userinfo, refresh, rejet d'un token dont la
    composante classique a été retirée ;
  - import du vecteur ML-DSA-87-ES384 (même `kid`) ;
  - `private_key_jwt` composite, accepté puis refusé une fois la composante classique retirée.
