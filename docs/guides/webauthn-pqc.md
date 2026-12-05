# Passkeys post-quantiques (WebAuthn ML-DSA, expérimental)

Le module `pqc-webauthn` ajoute à Keycloak des passkeys qui signent avec **ML-DSA**
(COSE `-48` ML-DSA-44, `-49` ML-DSA-65, `-50` ML-DSA-87, draft-ietf-cose-dilithium). Il ne modifie pas le cœur de
Keycloak ni webauthn4j : la vérification est écrite d'après WebAuthn Level 3, et les signatures sont vérifiées par le
JDK ([ADR 0003](../architecture/0003-webauthn-hors-core.md)).

| Composant | Identifiant | Rôle |
|---|---|---|
| Action requise | `pqc-webauthn-register` | Enregistre une passkey ML-DSA (attestation `none` ou `packed` auto-attestée) |
| Authenticator | `pqc-webauthn-authenticator` | Vérifie une assertion ML-DSA pour un utilisateur déjà identifié |
| Type de credential | `webauthn-pqc` | Stockage séparé des passkeys classiques, visible et supprimable dans la console de compte |

**Disponibilité côté navigateur.** En décembre 2026, aucun navigateur ni aucune clé de sécurité grand public ne
propose ML-DSA en WebAuthn. Ce module prépare le terrain pour les authentificateurs logiciels et matériels qui
arrivent. Les tests e2e l'exercent avec un authentificateur logiciel injecté dans Puppeteer.

## Mise en place

1. *Authentication → Required actions → Register* : « Post-quantum passkey (ML-DSA) registration », activée.
2. Créer un flow navigateur (ou dupliquer `browser`) :
   - `Username Password Form` en **REQUIRED** ;
   - `Post-quantum passkey (ML-DSA)` en **REQUIRED** (second facteur) ou **ALTERNATIVE**.

   Au premier login, un utilisateur sans passkey passe par l'action requise d'enregistrement. Ensuite, la passkey
   est demandée à chaque connexion.
3. Lier ce flow au realm (*Authentication → Bind flow → Browser flow*).

L'authenticator **exige un utilisateur déjà identifié**. Le placer seul derrière un formulaire de nom d'utilisateur
permettrait à quiconque connaît un identifiant d'enregistrer sa propre passkey au premier login. Il faut toujours un
premier facteur (mot de passe, lien magique, IdP) avant l'enregistrement.

### Options

| Où | Option | Défaut |
|---|---|---|
| Authenticator (configuration d'exécution) | `user-verification-required` : refuser les assertions sans drapeau UV | `false` |
| Serveur (`--spi-required-action--pqc-webauthn-register--user-verification`) | `preferred` ou `required` à l'enregistrement | `preferred` |
| Serveur (`--spi-required-action--pqc-webauthn-register--algorithms`) | Identifiants COSE acceptés, par ordre de préférence | `-50,-49,-48` |

Le RP ID est l'hôte de l'URL frontale de Keycloak, et la seule origine acceptée est l'origine frontale
(`scheme://hôte[:port]`). Derrière un reverse proxy, l'option `hostname` doit refléter l'URL publique.

## Vérifications effectuées

Ces vérifications sont implémentées dans `PqcWebAuthn`, et chacune est couverte par un test unitaire et, pour la
plupart, par un test e2e :

- `clientDataJSON` :
  - `type` (`webauthn.create` ou `webauthn.get`) ;
  - challenge à usage unique (note de session d'authentification, supprimée dès la réponse), comparé en temps
    constant ;
  - origine exacte, `crossOrigin` refusé.
- `authenticatorData` :
  - `rpIdHash` ;
  - UP obligatoire, UV si exigé, BS sans BE refusé ;
  - pas d'octets en trop, CBOR à longueurs définies uniquement, profondeur bornée.
- Clé COSE : `kty` AKP (7), `alg` parmi ceux autorisés, taille exacte de `pub`, refus de tout paramètre privé ou
  inconnu.
- Attestation :
  - `none` avec `attStmt` vide ;
  - `packed` auto-attestée, avec `alg` égal à celui de la clé et signature vérifiée par la clé attestée ;
  - les chaînes `x5c` et les autres formats sont refusés, faute de PKI d'attestation ML-DSA.
- Assertion :
  - signature ML-DSA pure (contexte vide) sur `authenticatorData ‖ SHA-256(clientDataJSON)` ;
  - credential appartenant à l'utilisateur ;
  - `userHandle` cohérent ;
  - compteur strictement croissant, sauf pour les authentificateurs sans compteur (toujours 0).

Chaque refus est journalisé comme événement (`INVALID_REGISTRATION` ou `INVALID_USER_CREDENTIALS`) avec un détail
`reason` stable : `bad_origin`, `counter_regression`, etc.

## Tests

- `PqcWebAuthnTest` : un authentificateur logiciel Java produit des cérémonies valides puis fautives, champ par champ.
- `e2e/tests/18-webauthn-pqc.test.js` passe par les vraies pages de login :
  - Puppeteer avec `navigator.credentials` remplacé par un authentificateur logiciel en Node (`e2e/lib/webauthn.js`,
    clés et signatures noble, CBOR encodé à part) ;
  - enregistrement puis connexions pour ML-DSA-44, -65 et -87, avec vérification du compteur stocké ;
  - refus d'une signature par une autre clé, d'une origine étrangère, d'un autre RP ID, d'un challenge rejoué, d'un
    `type` d'enregistrement, d'un compteur qui n'augmente pas, du drapeau UP absent, d'un credential inconnu et d'une
    auto-attestation forgée.

## Limites

- Pas de connexion sans nom d'utilisateur (credentials découvrables, `mediation: conditional`).
- L'unicité de l'identifiant de credential n'est vérifiée que pour l'utilisateur, pas dans tout le realm (WebAuthn
  §7.1 étape 22 recommande le realm). Il faudrait un index sur les credentials. Ce point est noté pour l'audit.
- Pas de vérification d'attestation matérielle (AAGUID, MDS) : il n'existe ni PKI ni métadonnées FIDO pour ML-DSA.
- Les passkeys classiques (politique WebAuthn native) et post-quantiques coexistent dans des flows distincts.
