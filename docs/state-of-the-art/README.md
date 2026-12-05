# État de l'art : cryptographie post-quantique pour Keycloak (Java)

> Arrêté au 2026-12-04. Les statuts IETF/NIST bougent vite : chaque identifiant non stabilisé est isolé dans un registre
> unique du code (`pqc-common`), avec la version du document implémentée.

## 1. Menace et contexte réglementaire

### 1.1 Ce qui a été publié début décembre 2026

| Date | Source | Contenu |
|---|---|---|
| 2026-11-16 | Anthropic → Cryptography Incident Review Group (CIRG) | 4 articles. Le principal décrit un algorithme **quantique** quasi-polynomial pour certaines instances Ring-LWE / Module-LWE, trouvé avec l'aide d'un modèle non publié. L'accélération croît avec le degré `n` de l'anneau. |
| 2026-11-30 | Statement CIRG | Les paramètres de ML-KEM / ML-DSA (`n = 256`, montée en sécurité par le rang `k`) restent hors de portée : coût > 2^1000 opérations quantiques pour les plus petits jeux. Recommandations : poursuivre la migration, **niveau de sécurité le plus élevé possible**, **constructions hybrides**. |
| 2026-12-02 | NSA, communiqué « NSA Advises Immediate Transition to Post-Quantum Cryptography » | Des entreprises d'IA de pointe ont divulgué des découvertes qui « impactent la sécurité de certains systèmes cryptographiques ». **Aucun algorithme nommé**. Demande d'accélérer CNSA 2.0, d'inventorier les dépendances cryptographiques, d'assurer l'agilité cryptographique. |
| 2026-12-02 | NSA / CISA / ONCD, déclaration conjointe | Les avancées IA récentes ne constituent pas une menace « immédiate et généralisée ». |
| 2026-12-04 | ANSSI, avis (rapporté par le billet Clever Cloud « Post-quantum cryptography: where we stand » du même jour) | En l'état des connaissances, pas d'implication pratique immédiate ; poursuivre la migration post-quantique, en hybride. |
| 2026-12 | Déclaration industrielle (Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI, Oracle) | Soutien à l'accélération de la migration vers les standards NIST PQC. |

**Lecture.** Rien de public ne montre une rupture classique de RSA/ECC. Le seul résultat concret et public **affaiblit la
confiance à long terme dans les réseaux structurés** (la famille de ML-KEM et ML-DSA) sans casser les jeux de paramètres
standardisés. Deux conséquences pour la conception :

1. **Hybrider** : une construction classique + PQ reste sûre si l'une des deux tient (contre « harvest now, decrypt
   later » côté chiffrement, et contre une faiblesse future de ML-DSA côté signature).
2. **Diversifier les hypothèses** : proposer une alternative hors réseaux structurés — SLH-DSA (hash), FrodoKEM (réseaux
   non structurés), et à terme HQC (codes).

### 1.2 Calendriers et doctrines

| Autorité | Position |
|---|---|
| NIST FIPS 203 / 204 / 205 (2024-08-13) | ML-KEM, ML-DSA, SLH-DSA finaux. |
| NIST FIPS 206 (FN-DSA / Falcon) | Soumis pour approbation en 2025-08 ; pas de version finale au 2026-12-04. |
| NIST HQC (« FIPS 207 ») | Sélectionné le 2025-03-11 ; finalisation attendue en 2027. |
| NIST IR 8547 (final 2026-10) | Algorithmes vulnérables au quantique **dépréciés après 2030, interdits après 2035**. ML-KEM-768 recommandé par défaut. Les hybrides ne seraient pas visés par l'interdiction de 2035. |
| NSA CNSA 2.0 | ML-KEM-1024, ML-DSA-87, LMS/XMSS (firmware), AES-256, SHA-384/512. Web, serveurs et cloud exclusivement CNSA 2.0 d'ici 2033. |
| ANSSI | Hybridation fortement recommandée pour tout produit protégeant des données au-delà de 2030. |
| BSI TR-02102-1 (2026-01) | Hybridation recommandée (classique + ML-KEM-768/1024) ; FrodoKEM et Classic McEliece cités comme options conservatrices. |
| EU ECCG | ML-KEM et ML-DSA ne doivent pas être utilisés seuls. |

**Conséquence pour un opérateur européen** : l'hybride est de fait attendu (France, Allemagne, certification UE),
le PQ pur reste nécessaire pour l'interopérabilité et la conformité CNSA 2.0 stricte.

## 2. Méthode de sélection

Ordre de préférence imposé par le cahier des charges :

1. **Implémentation native du langage** (JDK).
2. **Bibliothèque communautaire fiable et populaire** (BouncyCastle, webauthn4j).
3. **Implémentation maison d'un RFC** ou, à défaut, d'un draft IETF.
4. **Implémentation maison d'une publication validée par les pairs**.

Règle complémentaire : **aucune primitive cryptographique n'est réimplémentée**. Les niveaux 3 et 4 ne concernent que
la « colle » protocolaire (encodages JOSE, construction des messages composites, HPKE JOSE, URIs XMLDSig) au-dessus de
primitives des niveaux 1 et 2. Le niveau 4 n'est pas nécessaire : toutes les primitives retenues sont normalisées
(FIPS) ou publiées et analysées (FrodoKEM, X-Wing) et disponibles dans le JDK ou BouncyCastle.

## 3. Catalogue des implémentations Java

### 3.1 Niveau 1 — OpenJDK

| Fonction | JDK | Détail |
|---|---|---|
| KEM API `javax.crypto.KEM` | 21 (JEP 452) | Interface générique encapsulation/décapsulation. |
| **ML-KEM-512/768/1024** | 24 (JEP 496) | Provider SunJCE, `KeyPairGenerator`/`KEM` « ML-KEM ». |
| **ML-DSA-44/65/87** | 24 (JEP 497) | Provider SUN, `Signature` « ML-DSA », **contexte vide uniquement**, pas d'API pour `ctx`. |
| HSS/LMS | 21 | **Vérification uniquement** (SUN). |
| KDF API | 25 (JEP 510) | HKDF. |
| HPKE (RFC 9180) | 26 | `Cipher.getInstance("HPKE")`, KEM classiques uniquement. |
| ML-DSA dans jarsigner | 26 | — |
| **TLS 1.3 hybride X25519MLKEM768** | 27 (JEP 527), rétroporté 25.0.5 | Activé par défaut. Mesuré en 25.0.5 : seul X25519MLKEM768 est rétroporté (SecP256r1MLKEM768 et SecP384r1MLKEM1024 attendus en 27), et le serveur suit l'ordre du client (voir [TLS hybride](../guides/tls-hybride.md)). |
| ML-DSA dans les certificats/signatures TLS | aucun | Pas d'ML-DSA dans JSSE au 2026-12. |
| SLH-DSA, XMSS, FN-DSA, FrodoKEM, HQC | aucun | — |

Versions disponibles : JDK 25 LTS (25.0.5.1 du 2026-11-17 en Temurin), JDK 26, JDK 27 (GA 2026-09-15).
Keycloak 26.8 supporte JDK 17, 21 et 25 ; l'image officielle reste sur JDK 21.

### 3.2 Niveau 2 — bibliothèques

| Bibliothèque | Version | PQC |
|---|---|---|
| **BouncyCastle** `bcprov-jdk18on` | 1.86 (dans Keycloak 26.8.2), 1.87 (2026-11-11) | ML-DSA (avec `ContextParameterSpec`), HashML-DSA, SLH-DSA (12 jeux), ML-KEM, FrodoKEM, Classic McEliece, HQC, NTRU, Falcon pré-standard, LMS/HSS et XMSS dans le cœur (1.86), signatures composites (suivi de draft-ietf-lamps-pq-composite-sigs depuis 1.82/1.83), composite ML-KEM pour CMS, HPKE avec variantes ML-KEM et X-Wing (1.86), BCJSSE avec X25519MLKEM768 par défaut (1.87). Pas de couche JOSE. 1.87 casse la compatibilité HQC. |
| BC-FJA (FIPS) | 2.1.x, CMVP #4943 | Périmètre PQC validé non confirmé → mode FIPS hors périmètre. |
| **webauthn4j** | 0.32.0 | ML-DSA (COSE -48/-49/-50, kty AKP), JDK 24+ ou bcprov 1.86. Keycloak 26.8.2 embarque 0.30.3. |
| Nimbus JOSE+JWT | 10.x | ML-DSA annoncé sur la feuille de route, non livré. |
| jose4j | — | Pas de PQC identifiée. |
| Apache Santuario (xmlsec) | 3.0.6 / 4.0.4 | Pas de ML-DSA ; API d'enregistrement d'algorithmes disponible (`SignatureAlgorithm.register`, `JCEMapper`). |
| liboqs-java | 0.3.0 | Se déclare réservé au prototypage. Écarté. |
| JavaScript (tests indépendants) | `@noble/post-quantum` 0.7, `@noble/curves` 2.x | ML-DSA, SLH-DSA, ML-KEM, X-Wing. Utilisés comme **implémentation de référence indépendante** dans les tests e2e. |

### 3.3 Niveau 3 — standards et drafts à implémenter en « colle »

| Document | Statut | Contenu utilisé |
|---|---|---|
| **RFC 9964** — ML-DSA pour JOSE et COSE | Proposed Standard, 2026-05 | `kty: AKP`, `alg: ML-DSA-44/65/87`, `pub` = clé publique FIPS 204, `priv` = **graine de 32 octets**, ML-DSA pur, contexte vide. Thumbprint : `alg`, `kty`, `pub`. |
| draft-ietf-jose-pq-composite-sigs-07 | WG draft, 2026-11-23 | `ML-DSA-44-ES256`, `ML-DSA-65-ES256`, `ML-DSA-65-ES384`, `ML-DSA-87-ES384`, `ML-DSA-44-Ed25519` ; renvoie à **RFC 10073** pour la construction. |
| **RFC 10073** — Composite ML-DSA (X.509) | Proposed Standard, 2026-11 | `M' = "CompositeAlgorithmSignatures2025" ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M)` ; ML-DSA signe `M'` avec `ctx = Label`, l'algorithme classique signe `M'` ; signature = `mldsaSig ‖ tradSig` (ECDSA en DER). |
| draft-ietf-cose-sphincs-plus-11 | IESG | `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` en JOSE, `kty: AKP`, `pub` 32 octets, `priv` 64 octets. |
| draft-ietf-jose-hpke-encrypt-22 | RFC Editor Queue | JWE HPKE, modes intégré (`HPKE-n`) et Key Encryption (`HPKE-n-KE`, en-tête `ek`). |
| draft-ietf-jose-hpke-pq-pqt-02 | WGLC | `HPKE-8` (ML-KEM-768+P-256), `HPKE-9` (ML-KEM-768+X25519), `HPKE-10` (ML-KEM-1024+P-384), `HPKE-12` (ML-KEM-768), `HPKE-13` (ML-KEM-1024), KDF SHAKE256, AES-256-GCM, `kty: AKP`. |
| draft-ietf-hpke-hpke-05, draft-ietf-hpke-pq-05 | WG drafts | HPKE révisé (KDF à une étape SHAKE256), KEM ML-KEM (clé privée = graine 64 octets) et hybrides. |
| draft-ietf-cose-pqc-kem-01 | WG draft | COSE uniquement ; remplace draft-ietf-jose-pqc-kem (abandonné). |
| draft-eastlake-rfc9231bis-xmlsec-uris-11 | Individuel | URIs XMLDSig `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87`, `#slh-dsa-*`, `#ml-kem-*`, `#x-wing`. |
| RFC 9881 / 9909 / 9935 | Proposed Standards | ML-DSA, SLH-DSA, ML-KEM dans X.509 (OID, encodages SPKI) — certificats `x5c` et SAML. |
| RFC 10024 | Proposed Standard, 2026-08 | Groupes TLS hybrides (X25519MLKEM768 = 0x11EC). |
| draft-ietf-tls-mldsa-05 | Last Call | ML-DSA dans TLS 1.3 (non supporté par JSSE ni Envoy). |
| WebAuthn | — | COSE -48/-49/-50 ; aucun authentificateur certifié FIDO ne supporte ML-DSA au 2026-12. |
| OAuth / OpenID Foundation | — | Aucun profil PQC (FAPI, OIDC) publié. |

**Composites et BouncyCastle.** Les cinq vecteurs JOSE de draft-ietf-jose-pq-composite-sigs-07 (annexe A.1) sont
vérifiés par les algorithmes composites de BouncyCastle 1.86 (`MLDSA87-ECDSA-P384-SHA512`…). Les composites relèvent donc
du niveau 2 et non d'une colle maison : seul l'encodage JOSE est à écrire ([ADR 0006](../architecture/0006-composite-bouncycastle.md)).

### 3.4 Niveau 4 — publications

Non utilisé. FrodoKEM (soumission NIST round 3, standardisation ISO en cours, recommandé par BSI/ANSSI) n'a pas
d'identifiant JOSE : nous définissons des identifiants **privés et expérimentaux** documentés (voir § 5.3), en
réutilisant la construction HPKE JOSE.

## 4. Familles d'algorithmes : propriétés et tailles

### 4.1 Signatures

| Algorithme | Hypothèse | Niveau NIST | Clé publique | Signature | JOSE |
|---|---|---|---|---|---|
| ML-DSA-44 | Réseaux structurés (Module-LWE/SIS) | 2 | 1 312 o | 2 420 o | RFC 9964 |
| ML-DSA-65 | idem | 3 | 1 952 o | 3 309 o | RFC 9964 |
| **ML-DSA-87** | idem | 5 | 2 592 o | 4 627 o | RFC 9964, CNSA 2.0 |
| SLH-DSA-SHA2-128s | Fonctions de hachage | 1 | 32 o | 7 856 o | draft cose-sphincs-plus |
| SLH-DSA-SHAKE-256s | idem | 5 | 64 o | 29 792 o | identifiant expérimental |
| SLH-DSA-SHAKE-256f | idem | 5 | 64 o | 49 856 o | identifiant expérimental |
| **ML-DSA-87-ES384** | Réseaux + ECDLP | 5 | 2 689 o | ~4 730 o | draft jose composite-07 |
| FN-DSA (Falcon) | Réseaux NTRU | 1/5 | 897/1 793 o | 666/1 280 o | FIPS 206 non publié → écarté |
| LMS/XMSS | Hash, **à état** | — | — | — | Inadapté à la signature de tokens par un cluster (risque de réutilisation d'état) → écarté |

Point de vigilance : en base64url, une signature ML-DSA-87 fait ~6,2 Ko, une SLH-DSA-SHAKE-256f ~66 Ko. Les
`id_token_hint` en GET, les URLs de redirection et les en-têtes HTTP (proxy, Quarkus) doivent être dimensionnés.

### 4.2 Mécanismes d'encapsulation (KEM)

| Algorithme | Hypothèse | Niveau | Clé publique | Chiffré | JOSE |
|---|---|---|---|---|---|
| ML-KEM-768 | Réseaux structurés | 3 | 1 184 o | 1 088 o | `HPKE-12` |
| **ML-KEM-1024** | idem | 5 | 1 568 o | 1 568 o | `HPKE-13`, CNSA 2.0 |
| ML-KEM-768 + X25519 | hybride | 3 | 1 216 o | 1 120 o | `HPKE-9` |
| ML-KEM-768 + P-256 | hybride | 3 | 1 249 o | 1 153 o | `HPKE-8` |
| **ML-KEM-1024 + P-384** | hybride | 5 | 1 665 o | 1 665 o | `HPKE-10` |
| FrodoKEM-976 / -1344 | **Réseaux non structurés** (LWE) | 3 / 5 | 15 632 / 21 520 o | 15 792 / 21 696 o (variante salée ISO) | identifiant privé `HPKE-X-FRODO*-KE` |
| HQC | Codes quasi-cycliques | 1/3/5 | 2–7 Ko | 4–14 Ko | spec instable (BC 1.87 incompatible) → reporté |
| Classic McEliece | Codes de Goppa | 5 | ~1 Mo | ~200 o | clé publique incompatible avec un JWKS → écarté |

## 5. Surfaces Keycloak et choix retenus

### 5.1 Matrice

| Surface Keycloak | Mécanisme | Algorithmes livrés | Source |
|---|---|---|---|
| Clés de realm, JWS des tokens (access, ID, refresh, logout) | `KeyProvider` + `SignatureProvider` | ML-DSA-44/65/87, SLH-DSA-SHA2-128s/SHAKE-128s (+ niveau 5 expérimental), composites draft-07 | JDK (ML-DSA), BC (SLH-DSA, ML-DSA avec contexte pour les composites) |
| JWKS (`/certs`), thumbprint | patch core | `kty: AKP` | RFC 9964 / RFC 7638 |
| `private_key_jwt`, request objects signés, DPoP | `ClientSignatureVerifierProvider` | idem | idem |
| Brokering OIDC | `SignatureProvider` | idem | idem |
| Client policies | executors | « PQ obligatoire », « hybride obligatoire » | — |
| JWE (ID token, userinfo, JARM, request object) | `CekManagementProvider` + `JWEAlgorithmProviderLocator` | `HPKE-8-KE`, `HPKE-9-KE`, `HPKE-10-KE`, `HPKE-12-KE`, `HPKE-13-KE` ; mode intégré `HPKE-8/9/10/12/13` en bibliothèque ; FrodoKEM-976/1344 expérimental (`HPKE-X-FRODO*-KE`) | Colle HPKE maison (key schedule à une étape de hpke-hpke-06, hybrides QSF de hpke-pq-05 / concrete-hybrid-kems) sur ML-KEM, X-Wing, P-256/P-384, SHAKE256 et SHA3-256 de BC, AES-GCM du JDK ([ADR 0011](../architecture/0011-jwe-hpke-implementation.md)) |
| SAML (XMLDSig) | patch saml-core + Santuario | ML-DSA-44/65/87, SLH-DSA | URIs draft-eastlake-11 |
| WebAuthn | SPI autonome `pqc-webauthn` (authenticator, action requise, type de credential) | ML-DSA-44/65/87 (COSE -48/-49/-50) | Cérémonies WebAuthn L3 écrites d'après la spécification, ML-DSA du JDK, CBOR Jackson 2 ([ADR 0003](../architecture/0003-webauthn-hors-core.md)) |
| TLS | JDK 25.0.5 / Envoy 1.40 / Envoy Gateway | X25519MLKEM768 (JDK, BoringSSL), MLKEM1024 (BoringSSL) ; pas de SecP384r1MLKEM1024 | JDK, BoringSSL |
| Hachage de mots de passe, HMAC, AES | inchangé | PBKDF2-SHA512 / Argon2, HS512, AES-256 | Déjà résistants (Grover → 128 bits effectifs pour 256 bits) |

### 5.2 Choix par défaut

- **Signature** : composite `ML-DSA-87-ES384`. Niveau 5 (CNSA 2.0 pour la partie PQ), hybride (ANSSI/BSI/ECCG), et
  sûr tant que l'un des deux composants tient.
- **Chiffrement** : `HPKE-10-KE` (ML-KEM-1024 + P-384, mode Key Encryption).
- **Alternative hors réseaux structurés** : SLH-DSA pour les signatures, FrodoKEM-1344 pour le chiffrement.

### 5.3 Identifiants non standard

| Identifiant | Signification | Raison |
|---|---|---|
| `SLH-DSA-SHA2-256s`, `SLH-DSA-SHAKE-256s`, `SLH-DSA-SHAKE-256f`… | SLH-DSA niveau 5, construction du draft cose-sphincs-plus-11 | Le draft ne couvre que le niveau 1. |
| `HPKE-X-FRODO976-AES-KE`, `HPKE-X-FRODO976-SHAKE-KE`, `HPKE-X-FRODO1344-AES-KE`, `HPKE-X-FRODO1344-SHAKE-KE` | HPKE JOSE (mode Key Encryption) avec KEM FrodoKEM, kem_id privés `0xFF00`–`0xFF03` ([ADR 0012](../architecture/0012-jwe-frodokem.md)) | Aucun identifiant IETF. |

Ces identifiants ne sont **pas interopérables** et sont désactivables ; ils sont signalés comme expérimentaux
dans la console (nom de provider) et dans la documentation.

## 6. Ce qui ne peut pas être fait par SPI seul

Constaté dans le code de Keycloak 26.8.2 :

| Limite | Effet | Traitement |
|---|---|---|
| `JWSHeader.alg` est désérialisé dans l'enum `org.keycloak.jose.jws.Algorithm` | Keycloak ne peut relire aucun token dont l'`alg` n'est pas dans l'enum (userinfo, introspection, refresh, logout, DPoP…) | Patch core 0001 |
| `JWKSServerUtils.toJwk`, `JWKSUtils` (thumbprint), `JavaAlgorithm`, `KeyWrapper` ignorent AKP | Clés absentes du JWKS, `kid` et `jkt` incalculables | Patch core 0002 |
| `JWERegistry` ne connaît que la map statique du `CryptoProvider` ; `JWEHeader` sans `ek` | Impossible d'ajouter un `alg` JWE | Patch core 0003 |
| `saml-core SignatureAlgorithm` est une enum ; JSR-105 refuse les URIs inconnues | Impossible d'ajouter une méthode de signature XML | Patch core 0004 (API native Santuario, ADR 0004) |
| `CertificateUtilsProvider` ne sait signer qu'en RSA/EC/EdDSA | Pas de certificat auto-signé ML-DSA | Patch core 0005 |
| webauthn4j 0.30.3, mapping COSE codé en dur ; webauthn4j ≥ 0.31 exige Jackson 3, absent de 26.8.2 | Pas d'ML-DSA dans la politique WebAuthn native | **Pas de patch** : SPI WebAuthn PQ autonome (ADR 0003) |

Détail et construction : [`keycloak-patches/README.md`](../../keycloak-patches/README.md), [ADR 0002](../architecture/0002-patchs-core-minimaux.md).

Côté upstream : la PR ML-DSA keycloak/keycloak#54018 a été fermée sans merge le 2026-11-12 ; l'epic #43690 vise Keycloak 27.
Les patchs sont écrits pour être proposés en PR séparées.

## 7. Sources

- NSA, communiqué du 2026-12-02 : https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/
- NIST IR 8547 : https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- CNSA 2.0 FAQ : https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF
- JEP 452, 496, 497, 510, 527 : https://openjdk.org/jeps/
- BouncyCastle 1.86 / 1.87 : https://www.bouncycastle.org/resources/
- webauthn4j 0.32.0 : https://github.com/webauthn4j/webauthn4j/releases/tag/0.32.0.RELEASE
- RFC 9964, 10073, 9881, 9909, 9935, 10024 : https://www.rfc-editor.org/
- Drafts : https://datatracker.ietf.org/doc/ (draft-ietf-jose-pq-composite-sigs-07, draft-ietf-jose-hpke-encrypt-22,
  draft-ietf-jose-hpke-pq-pqt-02, draft-ietf-hpke-hpke-05, draft-ietf-hpke-pq-05, draft-ietf-cose-sphincs-plus-11,
  draft-ietf-cose-pqc-kem-01, draft-eastlake-rfc9231bis-xmlsec-uris-11, draft-ietf-tls-mldsa-05)
- Keycloak : epic https://github.com/keycloak/keycloak/issues/43690, PR https://github.com/keycloak/keycloak/pull/54018
- Envoy 1.40.0 : https://www.envoyproxy.io/docs/envoy/v1.40.0/version_history/v1.40/v1.40.0
