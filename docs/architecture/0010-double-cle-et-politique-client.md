# ADR 0010 — Double clé, rotation et executor de politique client `pqc-signature-algorithm`

- Statut : accepté
- Date : 2026-12-05

## Contexte

Un realm en production sert des dizaines de clients. Tous ne savent pas vérifier un token ML-DSA ou composite le même
jour : bibliothèques JOSE pas encore à jour, passerelles qui valident les JWT, partenaires externes. Il faut donc pouvoir :

- faire cohabiter clés classiques et post-quantiques dans un même realm et choisir l'algorithme **client par client** ;
- faire tourner les clés PQ avec les mécanismes habituels de Keycloak ;
- à la fin, **interdire** les algorithmes classiques, y compris pour les clients créés avant la migration.

## Décisions

1. **Double clé sans code dédié.** Keycloak choisit déjà la clé active de plus haute priorité *pour un algorithme
   donné*. Il suffit d'ajouter un provider `composite-generated` (ou `ml-dsa-*`, `slh-dsa-*`) à côté de `rsa-generated` :
   - le JWKS publie les deux clés ;
   - un client sans attribut d'algorithme suit `defaultSignatureAlgorithm` du realm ;
   - un client avec `id.token.signed.response.alg` / `access.token.signed.response.alg` reçoit l'algorithme demandé.

   Aucun « double token » (deux signatures sur un même JWT, JWS JSON général) : les clients OIDC attendent une
   sérialisation compacte, et le composite couvre déjà le besoin « classique **et** PQ » dans une seule signature.
2. **Rotation.** Les providers PQ respectent les statuts `active` / `enabled` des composants (`KeyStatus.from`) :
   - *active* : signe (la plus haute priorité gagne) et vérifie ;
   - *passive* (`active=false`) : ne signe plus, vérifie toujours, reste dans le JWKS ;
   - *disabled* (`enabled=false`) : retirée du JWKS, ses tokens sont refusés.
3. **Executor `pqc-signature-algorithm`** (module `pqc-clientpolicy`), sur le modèle de `secure-signature-algorithm` :
   - **enregistrement / mise à jour** (API admin et enregistrement dynamique) : les attributs absents reçoivent
     l'algorithme par défaut (`auto-configure`), un algorithme refusé fait échouer la requête
     (`invalid_client_metadata`) ;
   - **requêtes** (`enforce-on-requests`) : autorisation, PAR, token, refresh, client credentials, password, CIBA,
     device, token exchange, userinfo. L'algorithme **effectif** du client est vérifié : l'attribut, sinon le défaut du
     realm, sinon RS256. Un client non migré reçoit `unauthorized_client` au lieu de tokens classiques ;
   - **familles autorisées** : ML-DSA, SLH-DSA, COMPOSITE (toutes par défaut). Un profil « composite uniquement » suit la
     recommandation du CIRG de ne pas reposer sur les seuls réseaux structurés pendant la transition ;
   - **HMAC** (`allow-symmetric`, vrai par défaut) : HS256/384/512 restent acceptés pour ce que *le client* signe
     (request objects, `client_secret_jwt`). Shor ne s'applique pas à HMAC-SHA-2 et Grover ne fait que diviser le niveau
     de sécurité par deux. Ils restent refusés pour ce que *Keycloak* signe (ID token, access token, userinfo, JARM) ;
   - **authentification JWT du client** : si le client utilise `private_key_jwt` ou `client_secret_jwt`,
     `token.endpoint.auth.signing.alg` doit être fixé à un algorithme autorisé. Sans cet attribut, Keycloak accepte
     n'importe quel algorithme pour l'assertion, ce qui laisse la porte ouverte à une assertion RS256.
4. **Ce que l'executor ne remplit pas.** `user.info.response.signature.alg` n'est jamais rempli automatiquement :
   absent, le userinfo est du JSON non signé (rien à forger, la confidentialité repose sur TLS), et le remplir casserait
   les RP qui attendent du JSON. Il est validé s'il est présent. `access.token.signed.response.alg` n'est pas modifié par
   l'enregistrement dynamique (absent des métadonnées RFC 7591), mais il est contrôlé à l'exécution.
5. **Clients SAML ignorés** : l'executor ne traite que `openid-connect`. SAML aura ses propres contrôles (commit SAML).

## Conséquences

- La migration se pilote entièrement par l'API admin ou la console, sans redémarrage (guide
  [migration](../guides/migration-post-quantique.md)).
- Les refus apparaissent dans les événements Keycloak (`CLIENT_UPDATE_ERROR`, `LOGIN_ERROR` avec
  `unauthorized_client`) et sont donc visibles avant de basculer la politique sur tous les clients.
- Les refresh tokens restent signés en HS512 (clé `hmac-generated` du realm) : Keycloak les vérifie lui-même, et une
  clé symétrique de 512 bits n'est pas menacée par Shor.
- L'executor ne protège pas contre un administrateur qui désactive la politique : c'est une garde-fou de
  configuration, pas une frontière de sécurité.
