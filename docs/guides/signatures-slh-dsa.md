# Guide : signatures SLH-DSA

SLH-DSA (FIPS 205) est la signature post-quantique fondée uniquement sur des fonctions de hachage. Elle ne dépend d'aucune
hypothèse sur les réseaux euclidiens. Les signatures sont grosses et lentes à produire. Voir
[ADR 0008](../architecture/0008-slh-dsa-jose.md).

## Algorithmes

| `alg` | Statut | `pub` / `priv` | Signature |
|---|---|---|---|
| `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` | draft-ietf-cose-sphincs-plus-11 | 32 / 64 o | 7 856 o |
| `SLH-DSA-SHA2-256s`, `SLH-DSA-SHAKE-256s` | expérimental (niveau 5) | 64 / 128 o | 29 792 o |
| `SLH-DSA-SHAKE-256f` | expérimental (niveau 5) | 64 / 128 o | 49 856 o |

## Mise en œuvre

Les étapes sont les mêmes que pour ML-DSA (voir le [guide ML-DSA](signatures-ml-dsa.md)), avec ces providers :

- `slh-dsa-generated` : paramètre *Algorithm* ; `SLH-DSA-SHAKE-128s` par défaut ;
- `slh-dsa-imported` : JWK privé AKP. `priv` = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root. PK.root est vérifié à l'import.

## Quand l'utiliser

- **Oui** :
  - clés de longue durée et faible volume (signature de métadonnées SAML, request objects de clients critiques) ;
  - seconde signature dans une stratégie double clé, pour diversifier les hypothèses ;
  - clients `private_key_jwt` dont la clé doit survivre à une rupture des réseaux structurés.
- **Non** : algorithme par défaut d'un realm à fort trafic. Une connexion coûte ~0,8 s de CPU en variante `128s`.

## Tailles et limites HTTP

| Algorithme | Access token | `Authorization: Bearer` |
|---|---|---|
| 128s | ~11 000 caractères | OK |
| 256s | ~40 700 caractères | OK avec Keycloak ; à vérifier sur chaque proxy |
| 256f | ~67 500 caractères | **431** : au-delà de la limite de 64 Kio |

Pour les variantes de niveau 5, il y a deux options :
- passer le token dans le corps de la requête (`access_token`, RFC 6750 §2.2) ;
- relever `quarkus.http.limits.max-header-size` ainsi que les limites d'Envoy (`max_request_headers_kb`) et des autres
  proxys.

## Tests

- Unitaires (`SlhDsaTest`, `PqKeyProviderTest`) :
  - exemples JOSE du draft ;
  - PK.root falsifié refusé ;
  - génération, signature et vérification pour les 5 jeux ;
  - codec AKP ;
  - confusion de jeu de paramètres.
- e2e (`e2e/tests/11-slh-dsa.test.js`) :
  - login navigateur en 128s, vérification par `@noble/post-quantum`, userinfo, refresh ;
  - niveau 5 en `client_credentials`, token passé dans le corps, limite 431 ;
  - import de l'exemple du draft ;
  - `private_key_jwt` SLH-DSA-SHAKE-128s, avec la clé client analysée par le codec AKP.
