# Fédération OIDC et DPoP post-quantiques

Ni le brokering OIDC ni DPoP n'ont demandé de code spécifique : les deux chemins de Keycloak sont génériques dès lors
que l'en-tête `alg` n'est plus une enum (patch 0001), que les clés AKP sont lues depuis un JWKS et ont une empreinte
(patch 0002), et que les providers `pqc-jws` sont présents. Ce guide décrit la configuration et ce que vérifie le test
e2e `14-brokering-dpop`.

## Brokering Keycloak → Keycloak (ou tout IdP OIDC post-quantique)

### Côté IdP amont

- Clé de realm PQ (par exemple `composite-generated`, `ML-DSA-87-ES384`) et algorithme de signature par défaut, ou
  algorithme fixé sur le client du broker.
- Client du broker en `private_key_jwt` (*Client authenticator : Signed JWT*) :
  - `use.jwks.url = true` et `jwks.url` = JWKS du realm broker ;
  - `token.endpoint.auth.signing.alg` = algorithme de l'assertion (par exemple `ML-DSA-87`). Fixer cet attribut évite
    qu'un attaquant ayant obtenu une clé classique du broker puisse s'authentifier avec un autre algorithme ;
    l'executor `pqc-signature-algorithm` l'impose (voir le [guide de migration](migration-post-quantique.md)).

Attention : chaque realm contient déjà un client intégré nommé `broker`. Le client OIDC du broker doit porter un autre
identifiant.

### Côté broker

Fournisseur d'identité *OpenID Connect v1.0* :

| Champ | Valeur |
|---|---|
| *Validate signatures* | activé |
| *Use JWKS URL* | activé, URL du JWKS de l'IdP amont |
| *Client authentication* | *JWT signed with private key* |
| *Client assertion signature algorithm* | `ML-DSA-87` (une clé de realm active de cet algorithme est nécessaire) |

Les ID tokens de l'IdP amont sont vérifiés par `OIDCIdentityProvider.verifySignature` avec le provider de signature
correspondant à `alg` et la clé AKP du JWKS amont (cache `PublicKeyStorage`, rechargé sur `kid` inconnu).

### Ce que teste l'e2e

- Login Puppeteer via `kc_idp_hint` : ID token amont `ML-DSA-87-ES384` vérifié par le broker, assertion client
  `ML-DSA-87` acceptée par l'amont, utilisateur créé et lié (`federated-identity`), ID token du broker composite vérifié
  par l'implémentation Node indépendante.
- JWKS de validation incorrect : le broker refuse (`token signature validation failed`), aucun utilisateur créé.
- Assertion signée avec un autre algorithme que celui fixé côté amont (`ML-DSA-87-ES384` au lieu de `ML-DSA-87`) :
  `invalid_client_credentials` à l'amont, le login échoue.

### Taille de `client_assertion`

Keycloak limite la taille des paramètres « non-token » du token endpoint à 4000 caractères
(`req-params-default-max-size`). Une assertion `ML-DSA-87` fait environ 6,5 Ko, une assertion composite niveau 5
environ 7 Ko. Dans la configuration par défaut, ce n'est qu'un avertissement :

```
The size of OIDC parameter 'client_assertion' is longer (6566) than allowed (4000). Ignoring the parameter.
```

Le client est déjà authentifié quand ce contrôle a lieu : le paramètre est seulement retiré ensuite. Mais si
`add-req-params-fail-fast` est activé sur le provider `openid-connect` du SPI `login-protocol`, la requête est
**refusée**. Il faut alors relever `req-params-default-max-size`, par exemple à 65536. Les request objects (`request=`)
ne sont pas soumis à cette limite, mais l'URL d'autorisation reste bornée par les proxys : préférer PAR
(`/protocol/openid-connect/ext/par/request`) ou `request_uri`.

## DPoP (RFC 9449) avec des preuves post-quantiques

- Les algorithmes PQ apparaissent automatiquement dans `dpop_signing_alg_values_supported` : ML-DSA, SLH-DSA et
  composites, c'est-à-dire tous les providers de signature asymétriques.
- La preuve porte la clé publique AKP dans l'en-tête `jwk` (`kty`, `alg`, `pub`). Le token lié contient
  `cnf.jkt` = empreinte RFC 9964 (membres `alg`, `kty`, `pub`).
- Contrôles vérifiés en e2e :
  - preuves `ML-DSA-65`, `ML-DSA-87-ES384` et `ML-DSA-44-Ed25519` : token `DPoP`, `cnf.jkt` correct, userinfo accepté
    avec `ath` ;
  - preuve d'une autre clé sur un token lié : 401 ;
  - JWK de preuve contenant `priv` : refusée (`Private key material must not be present`) ;
  - confusion d'algorithme (en-tête `ML-DSA-65`, JWK `ML-DSA-44`, signature ML-DSA-44 valide) : refusée, car le
    vérifieur exige que l'algorithme de la clé corresponde à celui de l'en-tête ;
  - signature de preuve altérée : refusée.

Taille : une preuve `ML-DSA-44` fait environ 5 Ko (clé de 1312 o et signature de 2420 o, en base64url) ; une preuve
composite niveau 5 environ 10 Ko. Elle voyage dans un en-tête HTTP à chaque requête : vérifier les limites d'en-têtes
des passerelles. `ML-DSA-44` ou `ML-DSA-44-Ed25519` sont des choix raisonnables pour DPoP, car la preuve a une durée de
vie de quelques secondes.
