# ADR 0004 — PQ SAML signatures through the native Santuario API

- Status: accepted (experimental feature)
- Date: 2026-12-05

## Context

Keycloak signs and validates XML through JSR-105 (`javax.xml.crypto.dsig`). Santuario's JSR-105 implementation
(`DOMSignatureMethod`) rejects any `SignatureMethod` URI it does not know. There is no W3C URI for ML-DSA and SLH-DSA,
only draft-eastlake-rfc9231bis-xmlsec-uris-11: `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87`, etc.

Santuario's native API (`org.apache.xml.security.signature.XMLSignature`), on the other hand, can register new
algorithms (`SignatureAlgorithm.register`).

## Decision

- PQ algorithms go through the native API: one `SignatureAlgorithmSpi` is registered per algorithm, wrapping a
  `java.security.Signature` (JDK for ML-DSA, BouncyCastle for SLH-DSA).
- Classical algorithms stay on the original JSR-105 path, with no change in behaviour.
- PQ validation enforces:
  - the key designated by the `KeyInfo` (through Keycloak's `KeyLocator`), which is authoritative;
  - `secureValidation`;
  - rejection of duplicate ID attributes (signature wrapping);
  - a check that the signed element is the one the caller validates.
- Digest: SHA-512. Canonicalization: exclusive C14N.

## Consequences

- The URIs come from an individual draft: interoperability is limited to SPs that implement them, hence the
  "experimental" label in the console.
- Two XMLDSig code paths coexist. This is an audit point (algorithm confusion, wrapping).

## Verification

The `17-saml` e2e test verifies the signatures produced by Keycloak with an independent stack: xml-crypto for
canonicalization and digests, OpenSSL for ML-DSA and SLH-DSA. It also checks that Keycloak rejects badly signed
`AuthnRequest`s. See the [SAML guide](../guides/saml.md).
