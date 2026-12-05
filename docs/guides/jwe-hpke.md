# Chiffrement JWE post-quantique (HPKE)

Keycloak chiffre ID tokens, réponses userinfo et réponses d'autorisation (JARM) vers la clé publique du client, et
déchiffre les request objects que les clients chiffrent vers le realm. Ce module ajoute les algorithmes JWE HPKE à KEM
post-quantique de draft-ietf-jose-hpke-pq-pqt-02, en mode *Key Encryption*
([ADR 0005](../architecture/0005-jwe-hpke-mode-key-encryption.md), [ADR 0011](../architecture/0011-jwe-hpke-implementation.md)).

| `alg` | KEM | Niveau | `ek` (o) | Remarque |
|---|---|---|---|---|
| **`HPKE-10-KE`** | ML-KEM-1024 + P-384 | 5 | 1 665 | **Défaut du projet** (hybride, CNSA 2.0 pour la partie PQ) |
| `HPKE-8-KE` | ML-KEM-768 + P-256 | 3 | 1 153 | Hybride |
| `HPKE-9-KE` | X-Wing (ML-KEM-768 + X25519) | 3 | 1 120 | Hybride, le plus compact |
| `HPKE-13-KE` | ML-KEM-1024 | 5 | 1 568 | PQ seul |
| `HPKE-12-KE` | ML-KEM-768 | 3 | 1 088 | PQ seul |
| `HPKE-X-FRODO1344-SHAKE-KE`, `HPKE-X-FRODO1344-AES-KE` | FrodoKEM-1344 | 5 | 21 696 | **Expérimental**, réseaux non structurés |
| `HPKE-X-FRODO976-SHAKE-KE`, `HPKE-X-FRODO976-AES-KE` | FrodoKEM-976 | 3 | 15 792 | **Expérimental** |

Tous utilisent HPKE avec SHAKE256 et AES-256-GCM pour chiffrer la CEK. Le contenu est chiffré avec le `enc` choisi
(`A256GCM` recommandé ; `A128CBC-HS256` etc. fonctionnent aussi). L'en-tête protégé porte `ek`, le secret encapsulé ;
il est donc authentifié par l'AEAD du contenu.

## FrodoKEM (expérimental)

Ces algorithmes servent l'alternative « hors réseaux structurés » recommandée par le CIRG, la BSI et l'ANSSI
([ADR 0012](../architecture/0012-jwe-frodokem.md)). Leurs identifiants sont **privés au projet** (aucun
enregistrement IETF), et un client doit utiliser `pqc-common` ou réimplémenter la construction de l'ADR. Côté realm, la
clé `hpke-generated` ne stocke que sa graine de 32 octets : la clé privée FrodoKEM (43 Ko) ne tiendrait pas dans la
configuration d'un composant. La paire de clés est régénérée de façon déterministe.

Les tailles sont importantes :

- environ 29 Ko par clé dans le JWKS ;
- ID token chiffré : 29 Ko ou plus ;
- request object chiffré : environ 30 Ko, à envoyer en POST, par PAR ou par `request_uri`.

AES et SHAKE ne diffèrent que par la génération de la matrice publique. SHAKE est plus rapide sans AES-NI, AES l'est
avec.

## Chiffrer les tokens vers un client

1. Le client publie une clé AKP de chiffrement dans son JWKS (`jwks.url` ou `jwks.string`) :

   ```json
   { "kty": "AKP", "alg": "HPKE-10-KE", "use": "enc", "kid": "…", "pub": "<clé publique HPKE, base64url>" }
   ```

   `pub` est la sérialisation HPKE de la clé publique (pour les hybrides : clé ML-KEM ‖ point non compressé) ;
   la clé privée côté client est une graine (`priv`, 32 octets pour les hybrides et X-Wing, 64 pour ML-KEM).
2. *Clients → client → Advanced → Fine grain OpenID Connect configuration* :
   - *ID token encryption key management algorithm* : `HPKE-10-KE` ;
   - *ID token encryption content encryption algorithm* : `A256GCM` ;
   - idem pour userinfo (signature **et** chiffrement : le userinfo est un JWS imbriqué dans le JWE) et pour les
     réponses d'autorisation (JARM).

L'access token reste un JWT signé (il est destiné aux serveurs de ressources, pas au client).

## Request objects chiffrés vers le realm

1. Ajouter une clé de realm *hpke-generated* (*Realm settings → Keys → Add provider*), algorithme `HPKE-10-KE`. Elle
   apparaît dans `/protocol/openid-connect/certs` avec `use: enc`.
2. Sur le client : *Request object encryption algorithm* `HPKE-10-KE`, *Request object content encryption algorithm*
   `A256GCM`, et un algorithme de signature (par exemple `ML-DSA-65`).
3. Le client signe le request object puis le chiffre vers la clé `enc` du JWKS du realm (`kid` dans l'en-tête).
   Un request object chiffré fait facilement 8 à 10 Ko : l'envoyer en **POST** sur l'endpoint d'autorisation, par
   PAR ou par `request_uri` (une URL GET de cette taille dépasse la limite de ligne de requête de Quarkus et de la plupart
   des proxys).

**Attention : comportement amont.** `request.object.encryption.alg` ne rend pas le chiffrement obligatoire. Keycloak
vérifie l'algorithme *si* le request object est un JWE, mais accepte toujours un request object seulement signé. Le
test e2e `15-jwe-hpke` fige ce comportement. Pour exiger la confidentialité, il faut aujourd'hui un contrôle côté client
ou une évolution de Keycloak.

## Vérification indépendante

- `e2e/lib/hpke.js` : HPKE et JWE HPKE réécrits en JavaScript (KEM de noble, SHAKE de @noble/hashes, AES-GCM de
  node), validés par les vecteurs des drafts (`06-hpke-vectors`).
- `15-jwe-hpke` : ID tokens chiffrés avec les cinq algorithmes, déchiffrés en JavaScript puis signature composite
  vérifiée ; userinfo signé et chiffré (X-Wing) ; request object signé ML-DSA-65 et chiffré vers le realm (appliqué :
  `login_hint` pré-remplit le formulaire) ; refus d'une clé étrangère, d'un autre algorithme HPKE et d'un chiffré
  altéré.
- `16-jwe-frodokem` : ID tokens chiffrés avec les quatre variantes FrodoKEM, plus un request object chiffré vers une
  clé de realm FrodoKEM-1344. Le KEM tourne sur BouncyCastle via `e2e/tools/FrodoKem.java`, qui réécrit la dérivation
  de graine. HPKE et le JWE restent en JavaScript. Le test vérifie aussi que la configuration stockée reste sous
  2000 caractères et que l'API d'administration ne renvoie pas la graine.
- Côté Java : `FrodoKemHpkeTest` (réponses connues de la dérivation de graine, tailles, rejet implicite), `HpkeTest` (vecteurs hpke-pq et JOSE) et `HpkeKeycloakJweTest` (vecteurs JOSE déchiffrés par la classe
  `JWE` de Keycloak, tous les `enc`).

## Utilisation depuis une application Java

`pqc-common` peut servir de bibliothèque côté client :

```java
HpkeKeys.HpkePrivateKey key = HpkeKeys.generate(HpkeAlgorithm.HPKE_10_KE, new SecureRandom());
String jwe = HpkeJwe.encrypt(payload, key.publicKey(), kid, "A256GCM", new SecureRandom());
byte[] clear = HpkeJwe.decrypt(jwe, key).plaintext();
```

`HpkeJwe` gère aussi le mode intégré (`HPKE-10`, sans `enc`), que Keycloak n'expose pas.

## Limites

- Pas de mode PSK (`psk_id`), pas de suites HPKE classiques (`HPKE-0…7`), pas de JWE JSON multi-destinataires.
- JARM chiffré : même chemin de code que l'ID token (`TokenCategory.AUTHORIZATION_RESPONSE`), non couvert par un test
  e2e dédié.
