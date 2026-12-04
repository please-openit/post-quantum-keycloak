# ADR 0002 — Patchs core minimaux plutôt que SPI seuls ou fork

- Statut : accepté
- Date : 2026-12-05

## Contexte

Le cœur de Keycloak 26.8.2 ferme plusieurs portes aux algorithmes post-quantiques (état de l'art §6). La plus bloquante :
`JWSHeader` désérialise `alg` dans une enum, si bien que Keycloak ne peut relire aucun de ses propres tokens signés avec
un algorithme hors enum (userinfo, refresh, introspection, logout).

Trois options :

1. SPI seuls : impossible pour les tokens de realm.
2. Fork maintenu de Keycloak : coût de maintenance incompatible avec un service managé.
3. Série courte de patchs upstreamables, plus les SPI.

## Décision

Option 3. Cinq patchs (`keycloak-patches/`) sur le tag 26.8.2. Ils ouvrent des points d'extension sans embarquer
d'algorithme :

- `alg` JWS en chaîne ;
- SPI `AKPKeyCodec` ;
- SPI `JWEAlgorithmProviderLocator` ;
- algorithmes XMLDSig PQ ;
- certificats PQ.

Les jars patchés remplacent ceux de la distribution officielle en gardant **le même nom de fichier**. Le modèle
d'application Quarkus généré par `kc.sh build` les référence par chemin. Les empreintes sont vérifiées dans l'image.

Les nouveaux points d'extension utilisent `ServiceLoader` (TCCL puis classloader du core) plutôt qu'un `Spi` Keycloak.
Ils sont appelés depuis du code statique (`JWERegistry`, `JWKSUtils`) qui n'a pas de `KeycloakSession`.

## Conséquences

- Chaque montée de version de Keycloak demande de rejouer `git am`, puis de relancer les tests ciblés et l'e2e.
- Les patchs sont prêts à être proposés en PR. Leur acceptation upstream réduirait le projet à des SPI.
- Le patch WebAuthn prévu initialement est abandonné (ADR 0003).
