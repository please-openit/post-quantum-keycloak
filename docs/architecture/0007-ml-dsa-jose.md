# ADR 0007 — ML-DSA en JOSE (RFC 9964) : clés, signature, choix d'implémentation

- Statut : accepté
- Date : 2026-12-05

## Contexte

RFC 9964 définit ML-DSA pour JOSE :

- `kty: AKP`, `alg: ML-DSA-44/65/87` ;
- `pub` = clé publique brute FIPS 204 ;
- `priv` = graine de 32 octets ;
- ML-DSA « pur » avec un contexte vide.

Le JDK 24+ fournit ML-DSA (JEP 497), mais l'import PKCS#8 d'une clé réduite à sa graine dépend de la version du JDK :
refusé en 24, accepté en 25.

## Décisions

1. **Primitive.** La signature et la vérification passent par le JDK (provider `SUN`). BouncyCastle n'est utilisé que si
   le JDK ne fournit pas l'algorithme (`JcaProviders`).
2. **Graine canonique.** La graine est la seule forme stockée : en base pour les clés générées, en `priv` du JWK pour
   les clés importées. BouncyCastle l'étend (`ML-DSA.KeyGen_internal`) puis la confie au JDK sous la forme RFC 9881
   `expandedKey`, acceptée par tous les JDK dotés de ML-DSA. La dérivation est validée par 15 vecteurs NIST ACVP
   (keyGen) et par l'exemple RFC 9964 A.1.
3. **kid.** Le `kid` est le thumbprint RFC 7638 sur `{alg, kty, pub}` (RFC 9964 §4), c'est-à-dire la même valeur que
   le `jkt` d'une preuve DPoP.
4. **Liaison clé ↔ algorithme.** L'algorithme d'une clé est lu dans son encodage (OID), jamais dans l'en-tête du JWS
   ni dans le membre `alg` d'un JWK client. Une clé ML-DSA-44 ne vérifie donc jamais un JWS annoncé `ML-DSA-87`.
   C'est plus strict que le vérifieur EdDSA de Keycloak, qui adopte l'`alg` du JWS quand le JWK n'en a pas.
5. **`at_hash` / `c_hash`.** OIDC Core lie ces empreintes au hash de l'algorithme JWS, et ML-DSA pur n'en a pas.
   Choix retenu :
   - SHA-256 pour ML-DSA-44 (catégorie 2) ;
   - SHA-384 pour ML-DSA-65 (catégorie 3) ;
   - SHA-512 pour ML-DSA-87 (catégorie 5).

   Aucune spécification ne tranche ce point au 2026-12-05. Un RP doit le connaître, et le choix sera aligné si
   l'OpenID Foundation publie une règle.
6. **Certificat.** Chaque clé porte un certificat auto-signé ML-DSA publié dans `x5c`, qui sert aussi à SAML. Il est
   produit par `pqc-keys` avec BouncyCastle PKIX (ADR 0009 §5).

## Conséquences

- Les clés privées (graines) sont stockées en clair dans la configuration des composants, comme les clés RSA
  générées de Keycloak. L'API d'administration ne les renvoie pas. À couvrir par le chiffrement de la base ou un coffre.
- Taille d'un token ML-DSA-87 : la signature fait 4 627 octets, soit 6 170 caractères en base64url. Mesures et
  recommandations : commit benchmarks.
