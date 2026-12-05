# ADR 0012 — FrodoKEM pour JWE HPKE : identifiants privés et clé dérivée d'une graine

- Statut : accepté (expérimental)
- Date : 2026-12-05
- Complète l'[ADR 0011](0011-jwe-hpke-implementation.md)

## Contexte

Le statement CIRG du 30 novembre 2026 recommande une alternative aux réseaux *structurés*. Pour le chiffrement, la
candidate mûre est **FrodoKEM**, qui repose sur LWE sans structure d'anneau ni de module. Elle est citée par la BSI
(TR-02102-1) et l'ANSSI, et sa normalisation ISO/IEC 18033-2 est en cours. BouncyCastle 1.86 l'implémente
(`FrodoKEMKeyPairGenerator`, `FrodoKEMGenerator`, `FrodoKEMExtractor`) dans sa variante *salée* du projet ISO, sous
les noms `frodokem976aes/shake` et `frodokem1344aes/shake`. Le JDK ne la propose pas.

Trois contraintes s'appliquent :

1. **Aucun identifiant.** Il n'existe ni kem_id HPKE ni `alg` JOSE pour FrodoKEM.
2. **Tailles.** La clé publique fait 15 632 octets (976) ou 21 520 octets (1344), le chiffré 15 792 ou 21 696 octets.
   La clé privée BouncyCastle fait 31 296 ou 43 088 octets.
3. **Stockage Keycloak.** La configuration d'un composant est stockée dans `COMPONENT_CONFIG.VALUE`, une colonne
   `NVARCHAR(2000)` (jpa-changelog-2.5.0). La clé privée ne tient pas dans cette colonne.

## Décision

- **Algorithmes JOSE privés**, en mode Key Encryption uniquement :

  | `alg` | KEM | kem_id privé | Niveau |
  |---|---|---|---|
  | `HPKE-X-FRODO976-AES-KE` | FrodoKEM-976-AES | `0xFF00` | 3 |
  | `HPKE-X-FRODO976-SHAKE-KE` | FrodoKEM-976-SHAKE | `0xFF01` | 3 |
  | `HPKE-X-FRODO1344-AES-KE` | FrodoKEM-1344-AES | `0xFF02` | 5 |
  | `HPKE-X-FRODO1344-SHAKE-KE` | FrodoKEM-1344-SHAKE | `0xFF03` | 5 |

  - Ces algorithmes réutilisent le reste des suites enregistrées : HPKE à une étape avec SHAKE256, AES-256-GCM,
    `Recipient_structure` et en-tête `ek`.
  - Le préfixe `HPKE-X-` les marque comme expérimentaux (`HpkeAlgorithm.experimental()`).
  - Les kem_id sont choisis loin des valeurs attribuées par l'IANA. Ils n'ont aucune valeur d'interopérabilité.
- **Clé privée = graine de 32 octets.** La paire de clés est régénérée à chaque chargement par
  `FrodoKEMKeyPairGenerator`. On lui fournit un `SecureRandom` déterministe qui sert le flux
  `SHAKE256("FrodoKEM-HPKE-KeyGen" ‖ graine)`. La génération FrodoKEM ne fait qu'un seul tirage d'aléa
  (`s ‖ seedSE ‖ z`, en un unique appel `nextBytes`). Ce mécanisme revient donc à la génération FrodoKEM normale avec un
  aléa dérivé d'une graine, comme le font les graines ML-KEM (`d ‖ z`) et X-Wing. La JWK privée porte la graine
  (`priv`), exactement comme les autres clés AKP du projet.
- **Garde-fou.** Le test `FrodoKemHpkeTest` fige les empreintes SHA-256 des clés publiques issues d'une graine fixe,
  enregistrées avec BouncyCastle 1.86. Si une montée de version de BouncyCastle modifie la consommation d'aléa,
  les clés de realm existantes changeraient en silence : ce test échoue alors au build. L'outil e2e
  `e2e/tools/FrodoKem.java` réécrit la dérivation séparément, et les tests e2e vérifient que Keycloak et cet outil
  s'accordent.
- **Pas de mode intégré**, pour la même raison qu'à l'[ADR 0005](0005-jwe-hpke-mode-key-encryption.md).

## Conséquences

- **Tailles.**
  - Une clé de realm FrodoKEM-1344 ajoute environ 29 Ko au JWKS.
  - Un ID token chiffré dépasse 29 Ko et un request object environ 30 Ko, ce qui impose POST, PAR ou `request_uri`.
  - Ces tailles restent acceptables pour des échanges backchannel, mais pas en GET ni dans un cookie.
- **Coût CPU.** La paire de clés est régénérée à chaque déchiffrement. Mesuré
  ([benchmarks](../benchmarks/README.md)) : décapsulation de 10 ms (976-SHAKE) à 30 ms (1344-AES), contre 0,6 ms pour `HPKE-10-KE`.
- **Interopérabilité nulle.** Le client doit utiliser `pqc-common`, ou réimplémenter la colle HPKE et la dérivation de
  graine décrites ici. C'est documenté dans le [guide JWE](../guides/jwe-hpke.md).
- **Dépendance à un comportement interne de BouncyCastle**, l'appel unique à `nextBytes`. Elle est couverte par le
  test de réponses connues, et c'est un point à auditer.
- **Révision.** Si l'IETF enregistre FrodoKEM pour HPKE ou JOSE, les identifiants privés seront remplacés et gardés en
  lecture le temps d'une rotation de clés.
