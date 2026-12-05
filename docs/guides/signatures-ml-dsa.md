# Guide: signing a realm's tokens with ML-DSA

This guide applies to the `please-open-it/keycloak-pqc:26.8.2` image, with the `pqc-common`, `pqc-keys` and `pqc-jws`
modules deployed in `/opt/keycloak/providers`.

## 1. Create the key

**Admin console**: *Realm settings → Keys → Providers → Add provider*.

| Provider | Use |
|---|---|
| `ml-dsa-generated` | Generates a random seed and a self-signed certificate. *Algorithm* parameter: `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` (default). Changing the algorithm regenerates the key. |
| `ml-dsa-imported` | Imports a private AKP JWK (RFC 9964), for example `{"kty":"AKP","alg":"ML-DSA-87","pub":"…","priv":"<seed>"}`. `pub` is optional. When provided, it must match the seed. Optional PEM certificate, on the same public key. |

**REST API**:

```bash
curl -X POST "$KC/admin/realms/$REALM/components" -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d '{
  "name": "ml-dsa-87", "providerId": "ml-dsa-generated", "providerType": "org.keycloak.keys.KeyProvider",
  "parentId": "<realm id>", "config": {"priority": ["200"], "algorithm": ["ML-DSA-87"]}
}'
```

The key shows up in the JWKS (`/realms/$REALM/protocol/openid-connect/certs`):

```json
{"kid":"<RFC 9964 thumbprint>","kty":"AKP","alg":"ML-DSA-87","use":"sig","pub":"…","x5c":["…"]}
```

## 2. Choose the token algorithm

- **For the whole realm**: *Realm settings → Tokens → Default signature algorithm* = `ML-DSA-87`
  (attribute `defaultSignatureAlgorithm`).
- **Per client** (migration strategy, see the [migration guide](post-quantum-migration.md)): *Client → Advanced →
  Fine grain OpenID Connect configuration*. The matching attributes are:
  - `access.token.signed.response.alg`;
  - `id.token.signed.response.alg`;
  - `user.info.response.signature.alg`;
  - `authorization.signed.response.alg`.

The ML-DSA algorithms are advertised in the OIDC discovery document: `id_token_signing_alg_values_supported`,
`token_endpoint_auth_signing_alg_values_supported`, `request_object_signing_alg_values_supported`, etc.

## 3. Clients authenticated with ML-DSA (`private_key_jwt`)

- *Client → Credentials → Client Authenticator* = "Signed JWT".
- *Signature algorithm* = `ML-DSA-65`.
- Public key: the client's JWKS, by URL or inline. The key must be a `kty: AKP` JWK with an ML-DSA `alg`.
  The algorithm is checked from the key itself (ADR 0007): an ML-DSA-44 key never verifies a JWS announced as
  `ML-DSA-65`.

## 4. Points of attention for relying parties

- `at_hash`, `c_hash`: SHA-256, SHA-384 or SHA-512 depending on the level (ADR 0007).
- Size: an ML-DSA-87 ID token exceeds 6 KB. Send `id_token_hint` with **POST** to the logout endpoint: with GET, the
  URL exceeds the usual proxy limits. Also check the header limits (`Authorization: Bearer`) of your reverse proxies
  ([benchmarks](../benchmarks/README.md)).
- Verification libraries tested: `@noble/post-quantum` (e2e). In Java: JDK 24+,
  `Signature.getInstance("ML-DSA-87")`.

## 5. Tests

- Unit:
  - `pqc-common`: NIST ACVP keyGen/sigVer vectors, RFC 9964 A.1 example, rejections (altered or truncated signature,
    key of another parameter set, inconsistent JWK);
  - `pqc-keys`: generated and imported providers, masking of secrets;
  - `pqc-jws`: tokens produced and verified through `JWSBuilder` and `TokenVerifier`, algorithm confusion.
- e2e (`e2e/tests/10-ml-dsa.test.js`), for the three levels:
  - browser login and independent verification with `@noble/post-quantum`;
  - `kid` equal to the thumbprint, `at_hash`;
  - userinfo, introspection, refresh, logout with `id_token_hint`;
  - rejection of an altered token;
  - imported key and masking of the private JWK;
  - ML-DSA-65 `private_key_jwt` (accepted; refused with another key or under algorithm confusion).
