# ADR 0004 — Signatures SAML PQ par l'API native Santuario

- Statut : accepté (fonctionnalité expérimentale)
- Date : 2026-12-05

## Contexte

Keycloak signe et valide le XML via JSR-105 (`javax.xml.crypto.dsig`). L'implémentation JSR-105 de Santuario
(`DOMSignatureMethod`) refuse toute URI de `SignatureMethod` qu'elle ne connaît pas. Il n'existe pas d'URI W3C
pour ML-DSA et SLH-DSA, seulement draft-eastlake-rfc9231bis-xmlsec-uris-11 :
`http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87`, etc.

L'API native de Santuario (`org.apache.xml.security.signature.XMLSignature`) permet en revanche d'enregistrer de
nouveaux algorithmes (`SignatureAlgorithm.register`).

## Décision

- Les algorithmes PQ passent par l'API native : enregistrement d'un `SignatureAlgorithmSpi` par algorithme, qui
  enveloppe une `java.security.Signature` (JDK pour ML-DSA, BouncyCastle pour SLH-DSA).
- Les algorithmes classiques restent sur le chemin JSR-105 d'origine, sans changement de comportement.
- La validation PQ applique :
  - la clé désignée par le `KeyInfo` (via le `KeyLocator` de Keycloak), qui fait autorité ;
  - `secureValidation` ;
  - le refus des attributs ID dupliqués (signature wrapping) ;
  - un contrôle que l'élément signé est bien celui que l'appelant valide.
- Digest : SHA-512. Canonicalisation : exclusive C14N.

## Conséquences

- Les URIs sont celles d'un draft individuel : interopérabilité limitée aux SP qui les implémentent, d'où le
  marquage « expérimental » dans la console.
- Deux chemins de code XMLDSig coexistent. C'est un point d'audit (confusion d'algorithme, wrapping).

## Vérification

Le test e2e `17-saml` vérifie les signatures produites par Keycloak avec une pile indépendante : xml-crypto pour la
canonicalisation et les digests, OpenSSL pour ML-DSA et SLH-DSA. Il vérifie aussi que Keycloak refuse les
`AuthnRequest` mal signées. Voir le [guide SAML](../guides/saml.md).
