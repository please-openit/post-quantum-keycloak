# SAML 2.0 with post-quantum XML signatures (experimental)

Core patch 0004 adds the ML-DSA and SLH-DSA XML signature methods to Keycloak
([ADR 0004](../architecture/0004-saml-native-santuario-api.md)). It applies them to responses, assertions, metadata
and to the validation of requests signed by SPs. The URIs come from draft-eastlake-rfc9231bis-xmlsec-uris-11, an
individual draft: **only an SP that implements the same URIs can verify these signatures.** That is why the feature
stays experimental.

| Client value (`saml.signature.algorithm`) | `SignatureMethod` URI | Realm key |
|---|---|---|
| `MLDSA_44`, `MLDSA_65`, `MLDSA_87` | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` (`-65`, `-87`) | `ml-dsa-generated` / `ml-dsa-imported` |
| `SLHDSA_SHA2_128S`, `SLHDSA_SHAKE_128S` | `…#slh-dsa-sha2-128s`, `…#slh-dsa-shake-128s` | `slh-dsa-generated` / `slh-dsa-imported` |
| `SLHDSA_SHA2_256S`, `SLHDSA_SHAKE_256S`, `SLHDSA_SHAKE_256F` | `…#slh-dsa-sha2-256s`… | same (level 5) |

All these methods use the SHA-512 digest and exclusive C14N canonicalization. ML-DSA and SLH-DSA are "pure", with an
empty context. Composites are not offered for SAML, as there is no XMLDSig draft for them.

## Configuration

1. Add an *ml-dsa-generated* (for example `ML-DSA-87`) or *slh-dsa-generated* realm key. The provider produces a
   self-signed X.509 certificate with the PQ key (RFC 9881 / RFC 9909). That certificate is published in the
   `/realms/<realm>/protocol/saml/descriptor` descriptor, with a `KeyName` equal to the JWKS `kid`. RSA keys stay
   published alongside.
2. On the SAML client (*Clients → client → Keys / Advanced → Signature and Encryption*):
   - *Signature algorithm*: `MLDSA_87`;
   - *Sign documents* and/or *Sign assertions*;
   - *SAML signature key name*: `KEY_ID`, so that the SP finds the key by `KeyName`.

   Keycloak picks the active realm key whose algorithm matches.
3. For requests signed by the SP (*Client signature required*), register the SP's ML-DSA or SLH-DSA certificate in
   *Keys → Signing keys config*. With the POST binding, the XML signature of the `AuthnRequest` is validated by the
   native Santuario API, with `secureValidation` and rejection of duplicate IDs.

Clients configured with `RSA_SHA256` or another classical algorithm keep the original JSR-105 path.

## Sizes

Measurements (e2e, response with signed document and assertion, `KeyInfo` with certificate):

| Algorithm | Signature (B) | XML response | Base64 `SAMLResponse` |
|---|---|---|---|
| RSA_SHA256 (RSA-2048) | 256 | 7.8 KB | 10.4 KB |
| MLDSA_44 | 2,420 | 22.2 KB | 29.5 KB |
| MLDSA_87 | 4,627 | 37.3 KB | 49.8 KB |
| SLHDSA_SHAKE_128S | 7,856 | 47.7 KB | 63.7 KB |

These responses go through the POST binding without trouble. With the redirect binding (logout), the signature travels
in the URL: ML-DSA exceeds the usual request line limits there, so logout is better configured with POST.

## Independent verification

`e2e/tests/17-saml.test.js` plays the SP:

- Puppeteer drives the SP-initiated login with the redirect binding. The `SAMLResponse` posted to the ACS is captured
  through request interception.
- Signatures are verified with **xml-crypto** (exclusive C14N, SHA-512 digests of the references) and **OpenSSL
  through Node** (ML-DSA, SLH-DSA). The key comes from the metadata certificates, never from the message's `KeyInfo`.
  The certificates' self-signature is checked by OpenSSL.
- Cases covered:
  - response and assertion signed with ML-DSA-87, then with SLH-DSA-SHAKE-128s;
  - the verifier refuses a modified `NameID`, another key, a key of another type and a rewritten method;
  - an `AuthnRequest` signed with ML-DSA-65 by the SP (certificate generated with the OpenSSL CLI) is accepted;
  - it is refused when signed by another key, modified after signing, or sent unsigned;
  - an `RSA_SHA256` client keeps working (non-regression).

On the Java side, the patch brings `PostQuantumXMLSignatureTest` (30 cases, including rejection of duplicate IDs).

The test SP is written in JavaScript rather than as a Java (Santuario) SP: it verifies with an XMLDSig stack
**different** from Keycloak's (xml-crypto rather than Santuario, OpenSSL rather than the JDK or BouncyCastle), which a
Santuario SP would not provide.

## Limitations

- SAML broker (Keycloak as the SP of an external IdP): validation stays upstream's, RSA and EC only.
- Signature with the redirect binding (`Signature` query string parameter): the upstream path accepts the PQ URIs
  through `SignatureAlgorithm`, but no e2e test covers it.
- Assertion encryption (XML Encryption): there is no standardized post-quantum KEM for XMLEnc, so it is unchanged
  (RSA-OAEP / AES).
