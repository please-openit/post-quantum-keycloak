# Guide de migration post-quantique d'un realm

Ce guide fait passer un realm existant (RS256) aux signatures post-quantiques **sans coupure**, en quatre étapes.
Il s'appuie sur les providers de clés PQ, sur la sélection d'algorithme par client native de Keycloak et sur l'executor
de politique client `pqc-signature-algorithm` ([ADR 0010](../architecture/0010-double-cle-et-politique-client.md)).

Algorithme cible recommandé : `ML-DSA-87-ES384` (composite niveau 5, voir [composites](signatures-composite.md)).

## Étape 1 — Ajouter la clé post-quantique (double clé)

Console : *Realm settings → Keys → Add provider → composite-generated*, algorithme `ML-DSA-87-ES384`.

API :

```bash
curl -X POST "$KC/admin/realms/$REALM/components" -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d '{
  "name": "pq-2026", "providerId": "composite-generated", "providerType": "org.keycloak.keys.KeyProvider",
  "parentId": "<id du realm>", "config": { "algorithm": ["ML-DSA-87-ES384"], "priority": ["100"] } }'
```

Effet : le JWKS publie la clé RSA **et** la clé AKP. Rien ne change pour les clients : le défaut du realm reste RS256.
Vérifier que les RP et les passerelles tolèrent un JWKS contenant une clé `kty: AKP` inconnue (la plupart l'ignorent ;
une bibliothèque qui rejette tout le JWKS doit être mise à jour avant d'aller plus loin).

## Étape 2 — Migrer les clients un par un

Pour chaque client dont la bibliothèque sait vérifier l'algorithme cible :

- *Clients → client → Advanced → Fine grain OpenID Connect configuration* : *Access token signature algorithm* et
  *ID token signature algorithm* à `ML-DSA-87-ES384` ;
- pour `private_key_jwt` : enregistrer la clé PQ du client (JWKS ou URL JWKS, `kty: AKP`) et fixer *Client assertion
  signature algorithm* ;
- request objects : fixer *Request object signature algorithm*.

Les autres clients continuent de recevoir du RS256. Le test e2e `13-dual-key-migration` couvre exactement cette situation
(client `rp` en RS256 et client `rp-pq` en composite dans le même realm).

Pour suivre l'avancement, attribuer un rôle client `pqc-migrated` aux clients migrés et activer la politique
`post-quantum-migrated-clients` de l'[exemple](../examples/client-policies-pqc.json) : toute modification ultérieure
qui réintroduirait un algorithme classique sur ces clients sera refusée.

## Étape 3 — Basculer le défaut du realm

*Realm settings → Tokens → Default signature algorithm* : `ML-DSA-87-ES384`.

Tous les clients **sans** algorithme explicite passent en PQ. Ceux qui doivent rester temporairement en RS256 doivent
avoir l'attribut `RS256` explicitement (c'est la liste des exceptions, à résorber).

## Étape 4 — Interdire le classique

Charger les profils et politiques d'exemple, puis activer `post-quantum-all-clients` :

```bash
jq '.profiles' docs/examples/client-policies-pqc.json | curl -X PUT "$KC/admin/realms/$REALM/client-policies/profiles" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d @-
jq '.policies' docs/examples/client-policies-pqc.json | curl -X PUT "$KC/admin/realms/$REALM/client-policies/policies" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d @-
```

À partir de là :

| Situation | Résultat |
|---|---|
| Création d'un client sans algorithme | Attributs remplis avec `ML-DSA-87-ES384` |
| Création ou mise à jour avec `RS256`, `ES256`, `PS256`, `EdDSA`, `none` | `400 invalid_client_metadata` |
| Client resté en RS256 (attribut ou défaut du realm) qui demande un token | `400 unauthorized_client` (token endpoint), redirection `error=unauthorized_client` (autorisation) |
| Client `private_key_jwt` sans algorithme d'assertion fixé | `unauthorized_client` : l'algorithme doit être fixé |
| `client_secret_jwt` en HS256 | Accepté si `allow-symmetric` (HMAC n'est pas menacé par Shor) |

Puis désactiver (statut *passive*, puis *disabled*) la clé `rsa-generated` une fois la durée de vie maximale des
tokens RS256 écoulée.

## Configuration de l'executor

| Option | Défaut | Rôle |
|---|---|---|
| `allowed-families` | toutes | `ML-DSA`, `SLH-DSA`, `COMPOSITE`. `["COMPOSITE"]` impose l'hybride |
| `default-algorithm` | `ML-DSA-87-ES384` | Algorithme posé sur les attributs absents ; ramené au niveau 5 de la première famille autorisée s'il est hors familles |
| `auto-configure` | `true` | Remplit les attributs absents. À `false`, le défaut du realm s'applique et il est contrôlé à l'exécution |
| `enforce-on-requests` | `true` | Contrôle l'algorithme effectif sur les requêtes d'autorisation, token, refresh et userinfo |
| `allow-symmetric` | `true` | Accepte HS256/384/512 pour les request objects et `client_secret_jwt` |

Attributs contrôlés : `id.token.signed.response.alg`, `access.token.signed.response.alg`,
`user.info.response.signature.alg` (seulement s'il est présent), `authorization.signed.response.alg`,
`request.object.signature.alg`, `token.endpoint.auth.signing.alg`.

## Rotation des clés post-quantiques

Même procédure que pour RSA :

1. ajouter une nouvelle clé (`pq-2027`) avec une priorité supérieure : elle signe les nouveaux tokens ;
2. passer l'ancienne en *passive* (`active=false`) : elle ne signe plus mais vérifie encore et reste dans le JWKS ;
3. après la durée de vie maximale des tokens (et des sessions hors ligne si les access tokens sont longs), la passer en
   *disabled* : elle sort du JWKS, ses tokens sont refusés ;
4. la supprimer.

Les trois statuts sont testés en e2e (`13-dual-key-migration`, suite « rotation »).

## Points d'attention

- **Taille des tokens** : environ 6,3 Ko de signature en base64url pour `ML-DSA-87-ES384`. Privilégier la déconnexion en
  POST (`id_token_hint` dans une URL GET peut dépasser les limites des proxys) et vérifier les tailles d'en-têtes des
  passerelles (voir le guide [composites](signatures-composite.md)).
- **SLH-DSA** : à réserver aux tokens rares (signature lente, 7,8 à 30 Ko). `SLH-DSA-SHAKE-256f` dépasse la limite
  d'en-tête de 64 Kio de Keycloak en `Authorization: Bearer`.
- **Refresh tokens** : signés en HS512 par la clé `hmac-generated`, inchangés et non concernés par la menace quantique.
