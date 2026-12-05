# Post-quantum OIDC federation and DPoP

Neither OIDC brokering nor DPoP needed specific code: both Keycloak code paths are generic once the `alg` header is no
longer an enum (patch 0001), AKP keys are read from a JWKS and have a thumbprint (patch 0002), and the `pqc-jws`
providers are installed. This guide describes the configuration and what the `14-brokering-dpop` e2e test checks.

## Keycloak → Keycloak brokering (or any post-quantum OIDC IdP)

### On the upstream IdP

- A PQ realm key (for example `composite-generated`, `ML-DSA-87-ES384`) and a default signature algorithm, or an
  algorithm set on the broker's client.
- The broker's client uses `private_key_jwt` (*Client authenticator: Signed JWT*):
  - `use.jwks.url = true` and `jwks.url` = the broker realm's JWKS;
  - `token.endpoint.auth.signing.alg` = the assertion algorithm (for example `ML-DSA-87`). Setting this attribute
    prevents an attacker who obtained a classical key of the broker from authenticating with another algorithm; the
    `pqc-signature-algorithm` executor requires it (see the [migration guide](post-quantum-migration.md)).

Note: every realm already contains a built-in client named `broker`. The broker's OIDC client must use another
client ID.

### On the broker

*OpenID Connect v1.0* identity provider:

| Field | Value |
|---|---|
| *Validate signatures* | on |
| *Use JWKS URL* | on, URL of the upstream IdP's JWKS |
| *Client authentication* | *JWT signed with private key* |
| *Client assertion signature algorithm* | `ML-DSA-87` (an active realm key of that algorithm is required) |

The upstream IdP's ID tokens are verified by `OIDCIdentityProvider.verifySignature` with the signature provider that
matches `alg` and the AKP key of the upstream JWKS (`PublicKeyStorage` cache, reloaded on an unknown `kid`).

### What the e2e test checks

- Puppeteer login through `kc_idp_hint`: the upstream `ML-DSA-87-ES384` ID token is verified by the broker, the
  `ML-DSA-87` client assertion is accepted upstream, the user is created and linked (`federated-identity`), and the
  broker's composite ID token is verified by the independent Node implementation.
- Wrong validation JWKS: the broker refuses (`token signature validation failed`), no user is created.
- Assertion signed with another algorithm than the one set upstream (`ML-DSA-87-ES384` instead of `ML-DSA-87`):
  `invalid_client_credentials` upstream, the login fails.

### Size of `client_assertion`

Keycloak limits the size of the "non-token" parameters of the token endpoint to 4000 characters
(`req-params-default-max-size`). An `ML-DSA-87` assertion is about 6.5 KB, a level 5 composite assertion about 7 KB.
With the default configuration, this is only a warning:

```
The size of OIDC parameter 'client_assertion' is longer (6566) than allowed (4000). Ignoring the parameter.
```

The client is already authenticated when this check runs: the parameter is only dropped afterwards. But if
`add-req-params-fail-fast` is enabled on the `openid-connect` provider of the `login-protocol` SPI, the request is
**refused**. In that case, raise `req-params-default-max-size`, for example to 65536. Request objects (`request=`) are
not subject to this limit, but the authorization URL is still bounded by proxies: prefer PAR
(`/protocol/openid-connect/ext/par/request`) or `request_uri`.

## DPoP (RFC 9449) with post-quantum proofs

- The PQ algorithms show up automatically in `dpop_signing_alg_values_supported`: ML-DSA, SLH-DSA and composites, i.e.
  every asymmetric signature provider.
- The proof carries the AKP public key in the `jwk` header (`kty`, `alg`, `pub`). The bound token contains
  `cnf.jkt` = RFC 9964 thumbprint (members `alg`, `kty`, `pub`).
- Checks covered in e2e:
  - `ML-DSA-65`, `ML-DSA-87-ES384` and `ML-DSA-44-Ed25519` proofs: `DPoP` token, correct `cnf.jkt`, userinfo accepted
    with `ath`;
  - proof from another key on a bound token: 401;
  - proof JWK containing `priv`: refused (`Private key material must not be present`);
  - algorithm confusion (`ML-DSA-65` header, `ML-DSA-44` JWK, valid ML-DSA-44 signature): refused, because the
    verifier requires the key's algorithm to match the header's;
  - altered proof signature: refused.

Size: an `ML-DSA-44` proof is about 5 KB (1312-byte key and 2420-byte signature, in base64url); a level 5 composite
proof about 10 KB. It travels in an HTTP header on every request: check the header limits of gateways. `ML-DSA-44` or
`ML-DSA-44-Ed25519` are reasonable choices for DPoP, since a proof lives for a few seconds.
