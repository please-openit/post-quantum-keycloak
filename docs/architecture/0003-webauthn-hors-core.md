# ADR 0003 — WebAuthn ML-DSA par un SPI autonome, sans monter webauthn4j

- Statut : accepté
- Date : 2026-12-05

## Contexte

Keycloak 26.8.2 embarque webauthn4j 0.30.3, qui ne connaît pas les algorithmes COSE ML-DSA (-48, -49, -50).
Le support arrive en 0.31/0.32. Or webauthn4j ≥ 0.31 dépend de **Jackson 3** (`tools.jackson.*`), absent de la
distribution 26.8.2, qui reste en Jackson 2.21.

Monter webauthn4j imposerait d'embarquer Jackson 3 et le CBOR Jackson 3 dans `lib/main`. La compilation de
`core` (module `mdoc/CborUtil`) casse aussi, parce qu'elle mélange les deux générations.

## Décision

Pas de patch core WebAuthn. Le module `pqc-webauthn` fournit un authenticator et une action requise dédiés
(« Passkey post-quantique »). Ils contiennent leur propre parseur d'`attestationObject` et d'`authenticatorData`
(CBOR via le Jackson 2 de la distribution), et vérifient les signatures ML-DSA par le JDK.

Les credentials sont stockés avec le type `webauthn-pqc`, séparé des passkeys classiques.

## Conséquences

- Le code de vérification WebAuthn PQ est à nous. C'est un point d'audit prioritaire : challenge, origine, `rpIdHash`,
  flags UP/UV, compteur, format d'attestation.
- Pas d'interopérabilité avec la politique WebAuthn native de Keycloak. Les deux mécanismes coexistent.
- À réévaluer quand Keycloak passera à Jackson 3 (Keycloak 27).

## Mise en œuvre

- `PqcWebAuthn` implémente les cérémonies sans dépendance Keycloak : client data, authenticator data, clé COSE AKP,
  attestations `none` et `packed` auto-attestée, assertion et compteur. `Cbor` mesure la longueur d'un élément CBOR
  (longueurs définies seulement), et Jackson CBOR décode les maps.
- L'authenticator demande un utilisateur déjà identifié, donc derrière un premier facteur. La connexion sans nom
  d'utilisateur n'est pas proposée.
- Les tests sont `PqcWebAuthnTest` (unitaires) et `18-webauthn-pqc` (e2e, authentificateur logiciel injecté dans
  Puppeteer). Voir le [guide](../guides/webauthn-pqc.md).
