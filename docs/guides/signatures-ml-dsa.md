# Guide : signer les tokens d'un realm avec ML-DSA

Ce guide s'applique à l'image `please-open-it/keycloak-pqc:26.8.2`, avec les modules `pqc-common`, `pqc-keys` et
`pqc-jws` déployés dans `/opt/keycloak/providers`.

## 1. Créer la clé

**Console d'administration** : *Realm settings → Keys → Providers → Add provider*.

| Provider | Usage |
|---|---|
| `ml-dsa-generated` | Génère une graine aléatoire et un certificat auto-signé. Paramètre *Algorithm* : `ML-DSA-44`, `ML-DSA-65` ou `ML-DSA-87` (défaut). Changer l'algorithme régénère la clé. |
| `ml-dsa-imported` | Importe un JWK privé AKP (RFC 9964), par exemple `{"kty":"AKP","alg":"ML-DSA-87","pub":"…","priv":"<graine>"}`. `pub` est facultatif. S'il est fourni, il doit correspondre à la graine. Certificat PEM facultatif, sur la même clé publique. |

**API REST** :

```bash
curl -X POST "$KC/admin/realms/$REALM/components" -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d '{
  "name": "ml-dsa-87", "providerId": "ml-dsa-generated", "providerType": "org.keycloak.keys.KeyProvider",
  "parentId": "<realm id>", "config": {"priority": ["200"], "algorithm": ["ML-DSA-87"]}
}'
```

La clé apparaît dans le JWKS (`/realms/$REALM/protocol/openid-connect/certs`) :

```json
{"kid":"<thumbprint RFC 9964>","kty":"AKP","alg":"ML-DSA-87","use":"sig","pub":"…","x5c":["…"]}
```

## 2. Choisir l'algorithme des tokens

- **Pour tout le realm** : *Realm settings → Tokens → Default signature algorithm* = `ML-DSA-87`
  (attribut `defaultSignatureAlgorithm`).
- **Par client** (stratégie de migration, voir le guide double clé) : *Client → Advanced → Fine grain OpenID Connect
  configuration*. Les attributs correspondants sont :
  - `access.token.signed.response.alg` ;
  - `id.token.signed.response.alg` ;
  - `user.info.response.signature.alg` ;
  - `authorization.signed.response.alg`.

Les algorithmes ML-DSA sont annoncés dans la découverte OIDC : `id_token_signing_alg_values_supported`,
`token_endpoint_auth_signing_alg_values_supported`, `request_object_signing_alg_values_supported`, etc.

## 3. Clients authentifiés par ML-DSA (`private_key_jwt`)

- *Client → Credentials → Client Authenticator* = « Signed JWT ».
- *Signature algorithm* = `ML-DSA-65`.
- Clé publique : JWKS du client, par URL ou en ligne. La clé doit être un JWK `kty: AKP` avec un `alg` ML-DSA.
  L'algorithme est contrôlé à partir de la clé elle-même (ADR 0007) : une clé ML-DSA-44 ne vérifie jamais un JWS annoncé `ML-DSA-65`.

## 4. Points d'attention pour les RP

- `at_hash`, `c_hash` : SHA-256, SHA-384 ou SHA-512 selon le niveau (ADR 0007).
- Taille : un ID token ML-DSA-87 dépasse 6 Ko. Envoyez `id_token_hint` en **POST** à l'endpoint de logout : en GET,
  l'URL dépasse les limites usuelles des proxys. Vérifiez aussi les limites d'en-têtes (`Authorization: Bearer`) de
  vos reverse proxys (benchmarks : commit 14).
- Bibliothèques de vérification testées : `@noble/post-quantum` (e2e). Côté Java : JDK 24+, `Signature.getInstance("ML-DSA-87")`.

## 5. Tests

- Unitaires :
  - `pqc-common` : vecteurs NIST ACVP keyGen/sigVer, exemple RFC 9964 A.1, rejets (signature altérée ou tronquée, clé d'un autre jeu de paramètres, JWK incohérent) ;
  - `pqc-keys` : providers générés et importés, masquage des secrets ;
  - `pqc-jws` : tokens produits et vérifiés via `JWSBuilder` et `TokenVerifier`, confusion d'algorithme.
- e2e (`e2e/tests/10-ml-dsa.test.js`), pour les trois niveaux :
  - login navigateur et vérification indépendante par `@noble/post-quantum` ;
  - `kid` égal au thumbprint, `at_hash` ;
  - userinfo, introspection, refresh, logout avec `id_token_hint` ;
  - rejet d'un token altéré ;
  - clé importée et masquage du JWK privé ;
  - `private_key_jwt` ML-DSA-65 (accepté ; refusé avec une autre clé ou en confusion d'algorithme).
