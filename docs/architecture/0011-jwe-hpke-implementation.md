# ADR 0011 — JWE HPKE post-quantique : ce qui vient de BouncyCastle, ce qui est écrit d'après les drafts

- Statut : accepté
- Date : 2026-12-05
- Précise l'[ADR 0005](0005-jwe-hpke-mode-key-encryption.md)

## Contexte

draft-ietf-jose-hpke-pq-pqt-02 enregistre `HPKE-8` (MLKEM768-P256), `HPKE-9` (MLKEM768-X25519, c'est-à-dire X-Wing),
`HPKE-10` (MLKEM1024-P384), `HPKE-12` (ML-KEM-768) et `HPKE-13` (ML-KEM-1024), toutes avec le KDF à une étape
**SHAKE256** et AES-256-GCM. Ces suites reposent sur le HPKE révisé (draft-ietf-hpke-hpke-06) et sur les KEM de
draft-ietf-hpke-pq-05.

BouncyCastle 1.86 fournit un HPKE RFC 9180 avec les KEM ML-KEM et X-Wing, mais **uniquement avec les KDF HKDF à deux
étapes**, et sans les hybrides MLKEM768-P256 / MLKEM1024-P384. Le JDK 25 n'a pas de HPKE (JDK 26 : KEM classiques
seulement).

## Décision

1. **Primitives : bibliothèques uniquement.**
   - BC : ML-KEM (`MLKEMGenerator`, `MLKEMExtractor`, clé privée = graine FIPS 203 de 64 octets), X-Wing
     (`XWingKEMGenerator`, `XWingKEMExtractor`), arithmétique P-256/P-384, X25519, SHAKE128/256, SHA3-256.
   - JDK : AES-GCM.
2. **Colle écrite d'après les drafts** (`pqc-common`, paquet `hpke`) :
   - key schedule à une étape et `LabeledDerive` (hpke-hpke-06 §4.4 et §5.1) ; mode base, single-shot (séquence 0) ;
   - `DeriveKeyPair` (hpke-pq-05) ;
   - hybrides QSF MLKEM768-P256 et MLKEM1024-P384 (concrete-hybrid-kems) : graine de 32 octets étendue par SHAKE256 en
     graine ML-KEM (64) et graine courbe (128 octets pour P-256, 48 pour P-384), scalaire par rejet,
     `ss = SHA3-256(ss_ML-KEM ‖ x(ECDH) ‖ ct_EC ‖ pk_EC ‖ label)` ;
   - clé publique X-Wing à partir de la graine (BC ne l'expose pas) ;
   - JWE : `Recipient_structure` = `"JOSE-HPKE rcpt" ‖ 0xFF ‖ enc ‖ 0xFF`, en-tête `ek`, aad HPKE vide en mode KE ;
     modes intégré et KE dans `HpkeJwe`.
3. **Validation par des vecteurs tiers, en Java et en JavaScript.**
   - hpkewg/hpke-pq `test-vectors.json` : `DeriveKeyPair`, clé publique et décapsulation pour les cinq KEM ; key
     schedule, déchiffrements et exports pour le vecteur à une étape (MLKEM768-P256, SHAKE128, AES-256-GCM).
   - draft-ietf-jose-hpke-pq-pqt-02 `examples/jose-vectors.json` : les dix exemples (cinq algorithmes, modes intégré
     et KE) sont déchiffrés par `HpkeJwe`, par la classe `JWE` de Keycloak (variantes KE, via le locator du patch 0003)
     et par l'implémentation JavaScript des tests e2e (`e2e/lib/hpke.js`, noble).
   - Ces vecteurs exercent le seul KDF à une étape publié (SHAKE128) ; SHAKE256 n'a pas de vecteur HPKE dédié, mais il
     est couvert par les exemples JOSE (qui l'utilisent tous) et par `DeriveKeyPair`.
4. **Keycloak : variantes `-KE` uniquement.**
   - `CekManagementProviderFactory` par algorithme (id = nom JOSE) : ils apparaissent dans la console et dans la
     discovery (`id_token_encryption_alg_values_supported`…).
   - `JWEAlgorithmProviderLocator` pour le déchiffrement (`JWE.verifyAndDecodeJwe`).
   - Provider de clés `hpke-generated` (`use: enc`, `kty: AKP`, défaut `HPKE-10-KE`).

   Le mode intégré reste dans la bibliothèque (ADR 0005).
5. **Clés.** `HpkePublicKey` / `HpkePrivateKey` portent la sérialisation HPKE brute et l'algorithme JOSE.
   `getEncoded()` de la clé privée renvoie `null` : la graine ne sort que par `seed()`, copie effacée après usage. Seule
   la graine est stockée en base (entrée de configuration non déclarée, comme pour les clés de signature).
6. **Hors périmètre.** Mode PSK (`psk_id`), algorithmes HPKE classiques `HPKE-0…7`, ChaCha20-Poly1305, JWE JSON
   multi-destinataires.

## Conséquences

- La colle HPKE et le combineur QSF sont des **points d'audit** : construction des entrées étiquetées,
  validation des points (sur la courbe, pas à l'infini ; cofacteur 1), effacement des secrets, vérification de la longueur
  de la CEK.
- Le jour où BC (ou le JDK) fournit HPKE-pq avec SHAKE256, `Hpke` peut être remplacé derrière la même interface ; les
  vecteurs restent la référence.
- Les drafts sont en WGLC ou en file RFC Editor : identifiants et constructions peuvent encore changer. Ils sont
  isolés dans `HpkeAlgorithm` et `QsfHybridKem`.
