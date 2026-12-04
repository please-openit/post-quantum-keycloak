# Patchs core Keycloak 26.8.2

Série minimale de patchs appliquée sur le tag `26.8.2`. Ils lèvent les verrous du cœur que nos SPI ne
peuvent pas contourner (voir [état de l'art §6](../docs/state-of-the-art/README.md#6-ce-qui-ne-peut-pas-être-fait-par-spi-seul)
et [ADR 0002](../docs/architecture/0002-patchs-core-minimaux.md)). Aucun patch n'ajoute d'algorithme : ils
ouvrent des points d'extension. Les algorithmes eux-mêmes sont livrés par les modules `pqc-*`.

Chaque patch est autonome, testé par des tests unitaires upstream, et rédigé pour être proposé en PR séparée.

| # | Patch | Modules | Changement | Tests ajoutés |
|---|---|---|---|---|
| 0001 | JWS : `alg` conservé en chaîne | core, services | `JWSHeader` garde la valeur brute (`getRawAlgorithm()`). `getAlgorithm()` renvoie l'enum ou `null` si l'algorithme est inconnu, au lieu de lever une exception Jackson. Une quinzaine d'appels `getAlgorithm().name()` passent à `getRawAlgorithm()`. `TokenVerifier` refuse proprement un algorithme inconnu. | `JWSHeaderRawAlgorithmTest` |
| 0002 | AKP de bout en bout | core, services | SPI `AKPKeyCodec` (ServiceLoader) pour l'encodage brut `pub`. Branche AKP dans `JWKBuilder` (avec `x5c`), `JWKSServerUtils.toJwk` et le thumbprint `JWKSUtils` (membres `alg`, `kty`, `pub`, RFC 9964 §4). `JavaAlgorithm` reconnaît les familles PQ. | `AKPEndToEndTest` (vecteur RFC 9964 A.1 : `kid` et JWS) |
| 0003 | JWE extensible | core, crypto/default | `JWEHeader` reçoit des paramètres génériques (`ek`…). SPI `JWEAlgorithmProviderLocator` (ServiceLoader) consulté par `JWERegistry` après les algorithmes intégrés. | `DefaultCryptoJWEExtensionTest` |
| 0004 | SAML : signatures XML ML-DSA / SLH-DSA (expérimental) | saml-core, services, admin-ui | L'enum `SignatureAlgorithm` reçoit `MLDSA_44/65/87` et `SLHDSA_*`, avec les URIs de draft-eastlake-rfc9231bis-xmlsec-uris-11. Signature et validation par l'API native Santuario (JSR-105 refuse les URIs inconnues). `SamlSigningKeys` choisit la clé du realm selon l'algorithme du client et publie les clés PQ dans les métadonnées. | `PostQuantumXMLSignatureTest` (30 cas, dont rejet des ID dupliqués) |
| 0005 | Certificats auto-signés ML-DSA / SLH-DSA | crypto/default | `BCCertificateUtilsProvider` signe les certificats avec la clé PQ (BouncyCastle `JcaContentSignerBuilder`), y compris pour des clés générées par le JDK. Les providers `pqc-keys` ne passent plus par ce chemin : ils signent leurs certificats eux-mêmes, composites compris (ADR 0009 §5). C'est un candidat au retrait. | `BCPostQuantumCertificateTest` |

## Hors série : WebAuthn

Le patch « webauthn4j 0.32 + COSE -48/-49/-50 » a été écarté. webauthn4j ≥ 0.31 dépend de Jackson 3, absent de la
distribution 26.8.2. ML-DSA en WebAuthn est livré par un SPI autonome, voir [ADR 0003](../docs/architecture/0003-webauthn-hors-core.md).

## Construction

```bash
keycloak-patches/build.sh          # clone/checkout 26.8.2, git am, mvn package + tests ciblés, overlay
SKIP_TESTS=1 keycloak-patches/build.sh
SKIP_ADMIN_UI=1 keycloak-patches/build.sh   # sans rebuild de la console (patch 0004 côté UI ignoré)
```

Le script :

- produit `target/overlay/org.keycloak.keycloak-*-26.8.2.jar` et `SHA256SUMS` ;
- installe ces jars dans le dépôt Maven local sous `it.pleaseopen.keycloak.pqc.patched:keycloak-*:26.8.2-pqc`, sans jamais écraser `org.keycloak:*:26.8.2`. Les modules `pqc-*` compilent contre eux ;
- garde les noms de fichiers de la distribution, parce que le modèle d'application Quarkus référence les jars par chemin ;
- lance les tests dans la même invocation Maven que l'empaquetage. Sinon, `surefire:test` seul résoudrait
  `keycloak-core` depuis `~/.m2`, c'est-à-dire le jar upstream non patché.

`pqc-dist/build-image.sh` copie ensuite l'overlay sur `/opt/keycloak/lib/lib/main/` et vérifie les empreintes dans l'image.

Le test e2e `e2e/tests/01-patched-core.test.js` vérifie sur l'image que les tokens et assertions client portant un
`alg` hors enum sont rejetés en 401/400, sans erreur 500.

## Régénérer la série

Les patchs sont maintenus dans un clone de travail (`.build/keycloak-src`, branche `pqc-patches`) :

```bash
cd .build/keycloak-src
git format-patch --zero-commit -N 26.8.2..pqc-patches -o ../../keycloak-patches/patches
```

## Limites connues

- CIBA (`CIBAAuthenticationRequest`) lit encore l'enum : une requête CIBA signée PQ n'est pas supportée.
- Côté broker SAML (`SAMLIdentityProvider`), la validation reste celle d'upstream : RSA/EC uniquement.
- `JWSHeader.getAlgorithm()` peut désormais renvoyer `null`. Tout code tiers qui appelle `.name()` dessus doit migrer
  vers `getRawAlgorithm()`.
