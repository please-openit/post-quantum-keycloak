# TLS 1.3 hybride post-quantique

Le canal TLS protège tous les échanges avec Keycloak : mots de passe, codes, tokens et cookies. Un attaquant qui
enregistre ce trafic aujourd'hui pourra le déchiffrer demain s'il casse l'échange de clés (*harvest now, decrypt
later*). C'est donc la première surface à migrer, et la plus simple : il suffit d'un échange de clés hybride
ML-KEM + ECDH (RFC 10024), sans changer les certificats.

Ce guide couvre trois points de terminaison TLS :

| Où | Pile | Groupes post-quantiques disponibles | Port dans le compose |
|---|---|---|---|
| Keycloak / Quarkus | JSSE, JDK 25.0.5 (rétroportage JEP 527) | `X25519MLKEM768` | 8443 |
| Envoy 1.40 | BoringSSL | `X25519MLKEM768`, `MLKEM1024` | 9443 (hybride préféré), 9444 (PQ seul) |
| Envoy Gateway (Kubernetes) | Envoy / BoringSSL, `ClientTrafficPolicy` | idem Envoy | 10443 (kind) |

Les certificats restent ECDSA P-384 : ni JSSE ni BoringSSL ne signent encore en ML-DSA dans TLS
(draft-ietf-tls-mldsa en Last Call). L'authentification du serveur reste donc classique. Elle ne protège que contre
un attaquant actif au moment de la connexion, ce qui laisse le temps de la migrer plus tard.

## Constats mesurés

Les tests e2e (`e2e/tests/19-tls-hybrid.test.js`) vérifient chaque ligne de ce tableau avec `openssl s_client -groups`
(OpenSSL 3.6). OpenSSL affiche `Negotiated TLS1.3 group` pour les groupes post-quantiques et `Peer Temp Key` pour les
classiques.

| Client propose | Keycloak :8443 | Envoy :9443 | Envoy :9444 |
|---|---|---|---|
| `X25519MLKEM768` | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| `X25519MLKEM768:X25519` (ordre des navigateurs) | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| `X25519:X25519MLKEM768` | **X25519** | X25519MLKEM768 | X25519MLKEM768 |
| `X25519` seul | X25519 | X25519 | refusé (alerte 40) |
| `MLKEM1024` | refusé | — | MLKEM1024 |
| `SecP384r1MLKEM1024` | refusé | refusé | refusé |

Trois points sont à retenir :

- **Le JDK n'a pas de préférence serveur pour les groupes.** Il garde la part de clé (*key share*) envoyée en premier
  par le client si elle fait partie des groupes autorisés, sans *HelloRetryRequest* vers un groupe hybride. BoringSSL
  applique au contraire l'ordre d'`ecdh_curves`. En pratique, Chrome, Firefox, Safari, curl 8.x et Node envoient
  `X25519MLKEM768` en premier, et obtiennent l'hybride partout. Pour l'imposer face à un client qui propose X25519 en
  premier, il faut le mode strict (ci-dessous) ou un Envoy devant.
- **Le rétroportage JDK 25 ne contient que `X25519MLKEM768`.** `SecP256r1MLKEM768` et `SecP384r1MLKEM1024` sont
  attendus avec JDK 27. Contrairement à ce que laissait penser la note du JEP, ils ne sont pas acceptés par
  `jdk.tls.namedGroups` en 25.0.5.
- **BoringSSL propose `MLKEM1024` seul, mais pas `SecP384r1MLKEM1024`.** Un profil CNSA 2.0 strict (ML-KEM-1024 seul)
  est donc possible derrière Envoy, mais pas dans Keycloak.

## Keycloak / Quarkus en direct

```yaml
KC_HTTPS_CERTIFICATE_FILE: /opt/keycloak/conf/tls/server.pem
KC_HTTPS_CERTIFICATE_KEY_FILE: /opt/keycloak/conf/tls/server-key.pem
KC_HTTPS_PROTOCOLS: TLSv1.3
KC_HTTP_MANAGEMENT_SCHEME: http
JAVA_OPTS_APPEND: -Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1,secp384r1
```

- `X25519MLKEM768` est déjà activé par défaut dans le JDK 25.0.5. La propriété `jdk.tls.namedGroups` sert à fixer
  l'ordre et à rendre la configuration explicite.
- **Mode strict post-quantique** : `-Djdk.tls.namedGroups=X25519MLKEM768`. Un client purement classique échoue alors
  au handshake. Un client qui propose X25519 en premier mais connaît l'hybride reçoit un *HelloRetryRequest* et
  bascule.
- `KC_HTTP_MANAGEMENT_SCHEME=http` garde l'interface de gestion (santé, métriques, port 9000) en HTTP. Sinon elle
  hérite du TLS de l'écoute principale, et la sonde de santé du conteneur échoue.
- `KC_HTTPS_PROTOCOLS=TLSv1.3` : les groupes hybrides n'existent qu'en TLS 1.3.

Les clients Java qui appellent Keycloak (adaptateurs, back-ends) sur JDK 25.0.5 ou plus négocient l'hybride sans
configuration. Sur un JDK plus ancien, BCJSSE 1.87 propose `X25519MLKEM768` par défaut.

## Envoy 1.40 devant Keycloak

`deploy/compose/envoy/envoy.yaml` définit deux écoutes :

```yaml
# :9443 hybride préféré
tls_params:
  tls_minimum_protocol_version: TLSv1_3
  ecdh_curves: [X25519MLKEM768, X25519, P-256, P-384]

# :9444 post-quantique seul
tls_params:
  tls_minimum_protocol_version: TLSv1_3
  ecdh_curves: [X25519MLKEM768, MLKEM1024]
```

- **Limites d'en-têtes** : un access token ML-DSA-87 + ES384 fait environ 6,5 Ko et passe en un seul en-tête
  `Authorization`. La limite par défaut d'Envoy (60 Ko) suffit. Le compose la monte à 96 Ko
  (`max_request_headers_kb`) pour laisser de la marge aux cookies de session et aux `id_token_hint` en GET. Le test
  e2e appelle userinfo à travers l'écoute PQ seule avec un token de ce type.
- **Nom d'hôte** : Envoy transmet à `keycloak:8080` en HTTP. `KC_HOSTNAME` doit refléter l'URL publique (ici
  `http://localhost:8080`, pour que l'émetteur des tokens soit le même sur tous les ports de démonstration). En
  production, mettre l'URL HTTPS publique et `KC_PROXY_HEADERS=xforwarded`.

## Envoy Gateway sur Kubernetes (kind)

`deploy/k8s/` contient une démonstration complète :

- `kind-config.yaml` : cluster `keycloak-pqc`, port hôte 10443 vers le NodePort 30443 ;
- `keycloak.yaml` : Keycloak PQC (image chargée dans kind) et PostgreSQL, en HTTP dans le cluster ;
- `gateway.yaml` : `GatewayClass`, `EnvoyProxy` (service NodePort), `Gateway` HTTPS, `HTTPRoute`, et la
  `ClientTrafficPolicy` qui fixe les groupes :

  ```yaml
  kind: ClientTrafficPolicy
  spec:
    targetRefs: [{ group: gateway.networking.k8s.io, kind: Gateway, name: keycloak }]
    tls:
      minVersion: "1.3"
      ecdhCurves: [X25519MLKEM768, X25519, P-256, P-384]
  ```

- `kind-up.sh` : crée le cluster, installe Envoy Gateway avec Helm (`EG_VERSION`, `v1.6.0` par défaut), charge
  l'image, crée le secret TLS à partir de la PKI de test, puis applique les manifestes.

```bash
make image k8s-up   # cluster kind, Envoy Gateway, Keycloak, Gateway sur https://localhost:10443
make k8s-e2e        # e2e/k8s/envoy-gateway.test.js
make k8s-down       # supprime le cluster
```

Prérequis : kind, kubectl et helm. Le test `e2e/k8s/envoy-gateway.test.js` est rangé hors de `e2e/tests/`, pour que
`make e2e` ne dépende pas de kind. Il vérifie :

- que X25519MLKEM768 est négocié ;
- que le serveur l'impose même quand le client propose X25519 en premier, comme Envoy dans le compose et à
  l'inverse du JDK ;
- le repli classique X25519 et P-384 ;
- le refus des groupes absents de `ecdhCurves` (MLKEM1024, SecP384r1MLKEM1024) ;
- l'émetteur HTTPS publié par Keycloak derrière le Gateway ;
- un access token composite `ML-DSA-87-ES384` accepté par userinfo à travers le Gateway.

Versions vérifiées : kind v0.33.0 (Kubernetes 1.37.0), Envoy Gateway v1.6.0, qui déploie le proxy
`envoyproxy/envoy:distroless-v1.36.2`.

**La `ClientTrafficPolicy` est indispensable.** Sans elle, le proxy déployé par Envoy Gateway v1.6.0 ne propose aucun
groupe hybride. Un client qui n'offre que X25519MLKEM768 échoue alors au handshake, et un client qui offre les deux
obtient X25519. Ce comportement a été vérifié en supprimant la politique.

## Vérifier un déploiement

```bash
openssl s_client -connect auth.example.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -E 'Negotiated TLS1.3 group|Verify return code'
```

- Il faut OpenSSL 3.5 ou plus récent. Un handshake raté affiche `Negotiated TLS1.3 group: <NULL>`.
- Dans Chrome : *DevTools → Security*, « Key exchange » doit indiquer `X25519MLKEM768`.
- Node (`tls.connect`) n'expose pas le groupe négocié : `getEphemeralKeyInfo()` renvoie `{}` en TLS 1.3 hybride.
  Node 25 négocie néanmoins l'hybride par défaut, comme le montre sa connexion à l'écoute PQ seule.

## Limites

- Authentification du serveur classique (certificats ECDSA) : pas de certificat ML-DSA dans TLS avant
  draft-ietf-tls-mldsa et son support dans JSSE et BoringSSL.
- Pas de `SecP384r1MLKEM1024` (l'hybride de niveau 5 recommandé par la NSA et le CIRG) ni côté JDK 25 ni côté
  BoringSSL. Le meilleur niveau disponible est `MLKEM1024` seul, derrière Envoy.
- Le mode strict casse les clients anciens (Java < 25.0.5 sans BCJSSE, OpenSSL < 3.5, navigateurs d'avant 2024).
  Il vaut mieux l'activer d'abord sur une écoute séparée, comme le port 9444, que sur le point d'entrée principal.
