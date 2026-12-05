# SAML 2.0 avec signatures XML post-quantiques (expérimental)

Le patch core 0004 ajoute à Keycloak les méthodes de signature XML ML-DSA et SLH-DSA
([ADR 0004](../architecture/0004-saml-api-native-santuario.md)). Il les applique aux réponses, aux assertions, aux
métadonnées et à la validation des requêtes signées par les SP. Les URIs viennent de
draft-eastlake-rfc9231bis-xmlsec-uris-11, un draft individuel : **seul un SP qui implémente ces mêmes URIs peut
vérifier ces signatures.** C'est pourquoi la fonctionnalité reste expérimentale.

| Valeur client (`saml.signature.algorithm`) | URI `SignatureMethod` | Clé de realm |
|---|---|---|
| `MLDSA_44`, `MLDSA_65`, `MLDSA_87` | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` (`-65`, `-87`) | `ml-dsa-generated` / `ml-dsa-imported` |
| `SLHDSA_SHA2_128S`, `SLHDSA_SHAKE_128S` | `…#slh-dsa-sha2-128s`, `…#slh-dsa-shake-128s` | `slh-dsa-generated` / `slh-dsa-imported` |
| `SLHDSA_SHA2_256S`, `SLHDSA_SHAKE_256S`, `SLHDSA_SHAKE_256F` | `…#slh-dsa-sha2-256s`… | idem (niveau 5) |

Toutes ces méthodes utilisent le digest SHA-512 et la canonicalisation C14N exclusive. ML-DSA et SLH-DSA sont « purs »,
avec un contexte vide. Les composites ne sont pas proposés en SAML, faute de draft XMLDSig.

## Configuration

1. Ajouter une clé de realm *ml-dsa-generated* (par exemple `ML-DSA-87`) ou *slh-dsa-generated*. Le provider produit
   un certificat X.509 auto-signé avec la clé PQ (RFC 9881 / RFC 9909). Ce certificat est publié dans le descripteur
   `/realms/<realm>/protocol/saml/descriptor`, avec `KeyName` égal au `kid` du JWKS. Les clés RSA restent publiées
   à côté.
2. Sur le client SAML (*Clients → client → Keys / Advanced → Signature and Encryption*) :
   - *Signature algorithm* : `MLDSA_87` ;
   - *Sign documents* et/ou *Sign assertions* ;
   - *SAML signature key name* : `KEY_ID`, pour que le SP retrouve la clé par `KeyName`.

   Keycloak choisit la clé de realm active dont l'algorithme correspond.
3. Pour les requêtes signées par le SP (*Client signature required*), enregistrer le certificat ML-DSA ou SLH-DSA du SP
   dans *Keys → Signing keys config*. En POST binding, la signature XML de l'`AuthnRequest` est validée par l'API
   native Santuario, avec `secureValidation` et le refus des ID dupliqués.

Les clients configurés en `RSA_SHA256` ou autre algorithme classique gardent le chemin JSR-105 d'origine.

## Tailles

Mesures (e2e, réponse avec document et assertion signés, `KeyInfo` avec certificat) :

| Algorithme | Signature (o) | Réponse XML | `SAMLResponse` base64 |
|---|---|---|---|
| RSA_SHA256 (RSA-2048) | 256 | 7,8 Ko | 10,4 Ko |
| MLDSA_44 | 2 420 | 22,2 Ko | 29,5 Ko |
| MLDSA_87 | 4 627 | 37,3 Ko | 49,8 Ko |
| SLHDSA_SHAKE_128S | 7 856 | 47,7 Ko | 63,7 Ko |

Ces réponses passent sans problème en POST binding. En redirect binding (logout), la signature voyage dans l'URL :
ML-DSA y dépasse les limites usuelles de ligne de requête, il vaut donc mieux configurer le logout en POST.

## Vérification indépendante

`e2e/tests/17-saml.test.js` joue le rôle du SP :

- Puppeteer mène le login, initié par le SP en redirect binding. La `SAMLResponse` postée sur l'ACS est capturée par
  interception de requête.
- Les signatures sont vérifiées avec **xml-crypto** (C14N exclusive, digests SHA-512 des références) et **OpenSSL
  via Node** (ML-DSA, SLH-DSA). La clé vient des certificats des métadonnées, jamais du `KeyInfo` du message.
  L'auto-signature des certificats est contrôlée par OpenSSL.
- Les cas couverts :
  - réponse et assertion signées en ML-DSA-87 puis en SLH-DSA-SHAKE-128s ;
  - le vérifieur refuse un `NameID` modifié, une autre clé, une clé d'un autre type et une méthode réécrite ;
  - une `AuthnRequest` signée ML-DSA-65 par le SP (certificat généré par le CLI OpenSSL) est acceptée ;
  - elle est refusée si elle est signée par une autre clé, modifiée après signature, ou envoyée sans signature ;
  - un client `RSA_SHA256` continue de fonctionner (non-régression).

Côté Java, le patch apporte `PostQuantumXMLSignatureTest` (30 cas, dont le rejet des ID dupliqués).

Le plan initial prévoyait un SP Java (Santuario) dans le compose. Le SP « test » en JavaScript lui a été préféré : il
vérifie avec une pile XMLDSig **différente** de celle de Keycloak (xml-crypto plutôt que Santuario, OpenSSL plutôt que
JDK ou BouncyCastle), ce qu'un SP Santuario n'aurait pas apporté.

## Limites

- Broker SAML (Keycloak en SP d'un IdP externe) : la validation reste celle d'upstream, RSA et EC uniquement.
- Signature en redirect binding (paramètre `Signature` de la query string) : le chemin upstream accepte les URIs PQ
  via `SignatureAlgorithm`, mais aucun test e2e ne le couvre.
- Chiffrement des assertions (XML Encryption) : pas de KEM post-quantique standardisé pour XMLEnc, donc inchangé
  (RSA-OAEP / AES).
