# Mesures : latences et tailles

Deux sources de mesures, reproductibles :

| Commande | Ce qu'elle mesure | Résultat |
|---|---|---|
| `make bench` | Latence de génération, signature, vérification, encapsulation et décapsulation ; tailles des clés, JWS, JWK et JWE. Code `pqc-common`, JVM de l'image (Temurin 25.0.5) | [`resultats.md`](resultats.md) |
| `e2e/tests/20-sizes.test.js` (dans `make e2e`) | Tailles des artefacts produits par un vrai Keycloak (tokens, JWKS, URL de logout, cookies), et codes HTTP obtenus face aux limites de Keycloak | `e2e/reports/sizes.md`, recopié ci-dessous |

**Méthode.** `pqc-bench` n'est pas JMH : le processeur d'annotations de JMH ne fait pas partie du build. Chaque
opération est chauffée pendant la moitié du budget (1,5 s par défaut), puis chronométrée appel par appel avec
`System.nanoTime()` jusqu'à épuisement du budget. Le tableau donne la médiane et le 95ᵉ centile. Cette méthode suffit
pour comparer les algorithmes entre eux sur une même machine, pas pour publier des chiffres absolus à la
microseconde. Les mesures de référence ont été faites sur un poste de développement Apple Silicon (Docker Desktop,
Linux aarch64, 10 cœurs visibles). Sur un serveur x86-64, les ordres de grandeur sont les mêmes, mais les
rapports peuvent varier.

## Latences

Chiffres complets dans [`resultats.md`](resultats.md). Médianes par opération, sur un cœur :

| Opération | Classique | Post-quantique |
|---|---|---|
| Signer un token | RS256 583 µs, ES256 86 µs, ES384 552 µs | ML-DSA-44 67 µs, ML-DSA-87 139 µs, **ML-DSA-87-ES384 410 µs**, SLH-DSA-128s 409 ms |
| Vérifier un token | RS256 24 µs, ES256 299 µs, ES384 1 009 µs | ML-DSA-44 25 µs, ML-DSA-87 63 µs, **ML-DSA-87-ES384 264 µs**, SLH-DSA-128s 387 µs |
| Générer une clé de realm | RSA-2048 45 ms | ML-DSA-87 109 µs, ML-DSA-87-ES384 738 µs, SLH-DSA-128s 128 ms |
| Chiffrer vers le client (encapsulation) | — | ML-KEM-1024 33 µs, X-Wing 83 µs, **ML-KEM-1024 + P-384 614 µs**, FrodoKEM-1344-SHAKE 7,5 ms |
| Déchiffrer un request object (décapsulation) | — | ML-KEM-1024 71 µs, **ML-KEM-1024 + P-384 628 µs**, FrodoKEM-976-SHAKE 10 ms, FrodoKEM-1344-AES 30 ms |

À retenir :

- **ML-DSA ne coûte rien en CPU.** Avec l'implémentation native du JDK 25 (provider `SUN`), ML-DSA-87 signe
  quatre fois plus vite que RS256 et vérifie presque aussi vite. La génération de clé est quasi instantanée, là où
  RSA-2048 prend 45 ms.
- **Le défaut composite `ML-DSA-87-ES384` coûte celui de sa moitié ECDSA.** Il reste plus rapide que RS256 en
  signature. La composante ECDSA passe par BouncyCastle, qui est ici plus rapide que l'implémentation P-384 du JDK
  (ES384 seul : 1 ms en vérification).
- Environ 2 400 signatures composites par seconde et par cœur. C'est très en dessous des autres coûts d'un login :
  le hachage du mot de passe à lui seul pèse des dizaines de millisecondes.
- **SLH-DSA signe en 0,4 à 0,7 s (variantes « s »).** Ce n'est pas utilisable pour signer des tokens à la volée, et
  ça limite un realm à quelques tokens par seconde et par cœur. La vérification reste rapide (moins de 2 ms). Ces
  algorithmes sont réservés à des signatures rares.
- **KEM** : ML-KEM et X-Wing sont négligeables. L'hybride par défaut `HPKE-10-KE` est dominé par l'ECDH P-384
  (0,6 ms). FrodoKEM coûte 10 à 30 ms par déchiffrement, parce que la paire de clés est régénérée à partir de la
  graine à chaque usage (ADR 0012). C'est 150 à 400 fois ML-KEM, acceptable pour des request objects chiffrés
  occasionnels, mais c'est un levier de déni de service si un endpoint accepte des JWE FrodoKEM non authentifiés.
- Les variantes SHAKE de FrodoKEM sont 1,5 fois plus rapides que les variantes AES sur ARM, où le JDK n'accélère
  pas l'AES utilisé par BouncyCastle pour l'expansion de matrice. Sur x86-64 avec AES-NI, l'écart peut s'inverser.

## Tailles et limites HTTP

Mesurées sur Keycloak 26.8.2 (realm de test, access token avec les scopes par défaut, en caractères) :

| Algorithme | Access token | ID token | Refresh token | Entrée JWKS | URL de logout GET | userinfo | logout GET | logout POST |
|---|--:|--:|--:|--:|--:|:-:|:-:|:-:|
| `RS256` | 1371 | 1030 | 713 | 1475 | 1112 | 200 | 200 | 200 |
| `ES384` | 1157 | 829 | 713 | 246 | 911 | 200 | 200 | 200 |
| `ML-DSA-44` | 4272 | 3925 | 724 | 7158 | 4011 | 200 | 200 | 200 |
| `ML-DSA-65` | 5457 | 5124 | 724 | 10051 | 5210 | 200 | 200 | 200 |
| `ML-DSA-87` | 7215 | 6896 | 724 | 13512 | 6982 | 200 | 200 | 200 |
| `ML-DSA-87-ES384` | 7376 | 7035 | 740 | 13932 | 7127 | 200 | 200 | 200 |
| `SLH-DSA-SHA2-128s` | 11552 | 11195 | 745 | 11015 | 11289 | 200 | 200 | 200 |
| `SLH-DSA-SHA2-256s` | 40800 | 40471 | 745 | 40350 | 40565 | 200 | 414 | 200 |
| `SLH-DSA-SHAKE-256f` | 67556 | 67225 | 748 | 67107 | 67320 | 431 | 414 | 200 |

Keycloak 26.8.2 fixe ses propres limites Quarkus (`application.properties` du serveur) :

| Limite | Valeur | Conséquence mesurée |
|---|--:|---|
| `quarkus.http.limits.max-initial-line-length` | 32 779 o | Le logout GET avec `id_token_hint` échoue en **414** à partir de SLH-DSA-256s (URL de 40 Ko) |
| `quarkus.http.limits.max-header-size` | 65 535 o | Un access token SLH-DSA-SHAKE-256f (67 Ko) est refusé en **431** sur userinfo |
| `quarkus.http.limits.max-form-attribute-size` | 131 072 o | Le logout POST passe pour tous les algorithmes |

À retenir :

- **ML-DSA et les composites passent partout.** Un access token `ML-DSA-87-ES384` (défaut du projet) fait environ
  7,4 Ko, soit 5,4 fois un token RS256. Il tient dans la limite de 8 Ko par ligne d'en-tête de nombreux proxys
  (`large_client_header_buffers 4 8k` de nginx, par exemple), mais avec peu de marge : `Authorization: Bearer ` plus
  le token donnent environ 7,4 Ko.
- **SLH-DSA-128s (11,5 Ko)** dépasse ces 8 Ko : il faut relever la limite du proxy.
- **SLH-DSA de niveau 5 n'est pas fait pour des tokens.** Les tokens SLH-DSA-256s cassent le logout GET, et ceux
  de SLH-DSA-256f dépassent la limite d'en-têtes de Keycloak lui-même. Ces algorithmes servent aux clés racines,
  aux signatures longue durée et aux métadonnées, pas aux tokens d'accès (voir le
  [guide SLH-DSA](../guides/signatures-slh-dsa.md)).
- **Le refresh token ne grossit pas.** Il est signé par la clé interne HS512 du realm, quel que soit l'algorithme
  choisi. Le cookie de session `KEYCLOAK_IDENTITY` est dans le même cas (vérifié par le test e2e). Les cookies du
  navigateur ne changent donc pas de taille.
- **L'entrée JWKS est dominée par `x5c`.** Keycloak publie le certificat auto-signé de la clé, lui-même signé avec
  le même algorithme : clé publique, plus signature, plus enveloppe X.509. Une entrée ML-DSA-87 fait 13,5 Ko, contre
  3,5 Ko pour la seule JWK.

## Recommandations de configuration

| Composant | Réglage | Valeur conseillée |
|---|---|---|
| Keycloak | Aucun pour ML-DSA et les composites | Limites par défaut suffisantes |
| Clients (RP) | Logout RP-initiated | Préférer **POST** (`id_token_hint` en formulaire) dès qu'on dépasse ML-DSA |
| Envoy | `max_request_headers_kb` | 60 Ko par défaut, suffisant. Le compose du dépôt met 96 Ko |
| nginx | `large_client_header_buffers` | `4 16k` pour ML-DSA et les composites, `4 32k` pour SLH-DSA-128s |
| Serveurs de ressources (Quarkus, Spring, Node) | Taille maximale des en-têtes | Au moins 16 Ko. Node accepte 16 Ko par défaut (`--max-http-header-size`), Tomcat 8 Ko (`maxHttpHeaderSize`, à relever) |
| Cookies applicatifs | Stocker un token dans un cookie | À éviter : un cookie est limité à 4 Ko par les navigateurs |
