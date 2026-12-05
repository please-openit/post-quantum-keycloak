# Guide: migrating a realm to post-quantum signatures

This guide moves an existing realm (RS256) to post-quantum signatures **without downtime**, in four steps. It relies on
the PQ key providers, on Keycloak's native per-client algorithm selection and on the `pqc-signature-algorithm` client
policy executor ([ADR 0010](../architecture/0010-dual-key-and-client-policy.md)).

Recommended target algorithm: `ML-DSA-87-ES384` (level 5 composite, see [composites](signatures-composite.md)).

## Step 1 — Add the post-quantum key (dual key)

Console: *Realm settings → Keys → Add provider → composite-generated*, algorithm `ML-DSA-87-ES384`.

API:

```bash
curl -X POST "$KC/admin/realms/$REALM/components" -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d '{
  "name": "pq-2026", "providerId": "composite-generated", "providerType": "org.keycloak.keys.KeyProvider",
  "parentId": "<realm id>", "config": { "algorithm": ["ML-DSA-87-ES384"], "priority": ["100"] } }'
```

Effect: the JWKS publishes the RSA key **and** the AKP key. Nothing changes for clients: the realm default stays RS256.
Check that relying parties and gateways tolerate a JWKS containing an unknown `kty: AKP` key (most ignore it; a library
that rejects the whole JWKS must be updated before going further).

## Step 2 — Migrate clients one by one

For each client whose library can verify the target algorithm:

- *Clients → client → Advanced → Fine grain OpenID Connect configuration*: set *Access token signature algorithm* and
  *ID token signature algorithm* to `ML-DSA-87-ES384`;
- for `private_key_jwt`: register the client's PQ key (JWKS or JWKS URL, `kty: AKP`) and set *Client assertion
  signature algorithm*;
- request objects: set *Request object signature algorithm*.

The other clients keep receiving RS256. The `13-dual-key-migration` e2e test covers exactly this situation (client
`rp` on RS256 and client `rp-pq` on composite in the same realm).

To track progress, give the migrated clients a `pqc-migrated` client role and enable the
`post-quantum-migrated-clients` policy of the [example](../examples/client-policies-pqc.json): any later change that
would reintroduce a classical algorithm on those clients is refused.

## Step 3 — Switch the realm default

*Realm settings → Tokens → Default signature algorithm*: `ML-DSA-87-ES384`.

Every client **without** an explicit algorithm moves to PQ. Those that must temporarily stay on RS256 must have the
`RS256` attribute set explicitly (that is the list of exceptions, to be reduced).

## Step 4 — Forbid classical algorithms

Load the example profiles and policies, then enable `post-quantum-all-clients`:

```bash
jq '.profiles' docs/examples/client-policies-pqc.json | curl -X PUT "$KC/admin/realms/$REALM/client-policies/profiles" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d @-
jq '.policies' docs/examples/client-policies-pqc.json | curl -X PUT "$KC/admin/realms/$REALM/client-policies/policies" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' -d @-
```

From then on:

| Situation | Result |
|---|---|
| Client created without an algorithm | Attributes filled in with `ML-DSA-87-ES384` |
| Creation or update with `RS256`, `ES256`, `PS256`, `EdDSA`, `none` | `400 invalid_client_metadata` |
| Client left on RS256 (attribute or realm default) asking for a token | `400 unauthorized_client` (token endpoint), redirect with `error=unauthorized_client` (authorization) |
| `private_key_jwt` client without an assertion algorithm set | `unauthorized_client`: the algorithm must be set |
| `client_secret_jwt` with HS256 | Accepted if `allow-symmetric` (HMAC is not threatened by Shor) |

Then disable the `rsa-generated` key (status *passive*, then *disabled*) once the maximum lifetime of RS256 tokens has
elapsed.

## Executor configuration

| Option | Default | Role |
|---|---|---|
| `allowed-families` | all | `ML-DSA`, `SLH-DSA`, `COMPOSITE`. `["COMPOSITE"]` requires hybrids |
| `default-algorithm` | `ML-DSA-87-ES384` | Algorithm set on missing attributes; brought back to level 5 of the first allowed family if it is outside the allowed families |
| `auto-configure` | `true` | Fills in missing attributes. With `false`, the realm default applies and is checked at runtime |
| `enforce-on-requests` | `true` | Checks the effective algorithm on authorization, token, refresh and userinfo requests |
| `allow-symmetric` | `true` | Accepts HS256/384/512 for request objects and `client_secret_jwt` |

Attributes checked: `id.token.signed.response.alg`, `access.token.signed.response.alg`,
`user.info.response.signature.alg` (only when present), `authorization.signed.response.alg`,
`request.object.signature.alg`, `token.endpoint.auth.signing.alg`.

## Rotating post-quantum keys

Same procedure as for RSA:

1. add a new key (`pq-2027`) with a higher priority: it signs new tokens;
2. set the old one to *passive* (`active=false`): it no longer signs but still verifies and stays in the JWKS;
3. after the maximum token lifetime (and that of offline sessions if access tokens are long-lived), set it to
   *disabled*: it leaves the JWKS, and its tokens are refused;
4. delete it.

The three statuses are tested in e2e (`13-dual-key-migration`, "rotation" suite).

## Points of attention

- **Token size**: about 6.3 KB of base64url signature for `ML-DSA-87-ES384`. Prefer POST logout (an `id_token_hint` in
  a GET URL can exceed proxy limits) and check the header sizes of gateways (see the [composites](signatures-composite.md)
  guide and the [benchmarks](../benchmarks/README.md)).
- **SLH-DSA**: keep it for rare tokens (slow signing, 7.8 to 30 KB). `SLH-DSA-SHAKE-256f` exceeds Keycloak's 64 KiB
  header limit in `Authorization: Bearer`.
- **Refresh tokens**: signed with HS512 by the `hmac-generated` key, unchanged and not affected by the quantum threat.
