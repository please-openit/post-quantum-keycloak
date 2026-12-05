# ADR 0010 — Dual key, rotation and the `pqc-signature-algorithm` client policy executor

- Status: accepted
- Date: 2026-12-05

## Context

A production realm serves dozens of clients. Not all of them can verify an ML-DSA or composite token on the same day:
JOSE libraries not yet up to date, gateways that validate JWTs, external partners. So it must be possible to:

- run classical and post-quantum keys side by side in one realm and choose the algorithm **client by client**;
- rotate PQ keys with Keycloak's usual mechanisms;
- in the end, **forbid** classical algorithms, including for clients created before the migration.

## Decisions

1. **Dual key without dedicated code.** Keycloak already picks the active key with the highest priority *for a given
   algorithm*. Adding a `composite-generated` provider (or `ml-dsa-*`, `slh-dsa-*`) next to `rsa-generated` is enough:
   - the JWKS publishes both keys;
   - a client without an algorithm attribute follows the realm's `defaultSignatureAlgorithm`;
   - a client with `id.token.signed.response.alg` / `access.token.signed.response.alg` gets the algorithm it asks for.

   No "double token" (two signatures on one JWT, general JWS JSON serialization): OIDC clients expect a compact
   serialization, and the composite already covers the "classical **and** PQ" need in a single signature.
2. **Rotation.** The PQ providers honour the `active` / `enabled` statuses of components (`KeyStatus.from`):
   - *active*: signs (the highest priority wins) and verifies;
   - *passive* (`active=false`): no longer signs, still verifies, stays in the JWKS;
   - *disabled* (`enabled=false`): removed from the JWKS, its tokens are rejected.
3. **`pqc-signature-algorithm` executor** (module `pqc-clientpolicy`), modelled on `secure-signature-algorithm`:
   - **registration / update** (admin API and dynamic registration): missing attributes receive the default algorithm
     (`auto-configure`), a refused algorithm makes the request fail (`invalid_client_metadata`);
   - **requests** (`enforce-on-requests`): authorization, PAR, token, refresh, client credentials, password, CIBA,
     device, token exchange, userinfo. The client's **effective** algorithm is checked: the attribute, otherwise the
     realm default, otherwise RS256. A client that has not migrated gets `unauthorized_client` instead of classical
     tokens;
   - **allowed families**: ML-DSA, SLH-DSA, COMPOSITE (all by default). A "composite only" profile follows the CIRG
     recommendation not to rely on structured lattices alone during the transition;
   - **HMAC** (`allow-symmetric`, true by default): HS256/384/512 stay accepted for what *the client* signs (request
     objects, `client_secret_jwt`). Shor does not apply to HMAC-SHA-2, and Grover only halves the security level. They
     stay refused for what *Keycloak* signs (ID token, access token, userinfo, JARM);
   - **JWT client authentication**: if the client uses `private_key_jwt` or `client_secret_jwt`,
     `token.endpoint.auth.signing.alg` must be set to an allowed algorithm. Without that attribute, Keycloak accepts
     any algorithm for the assertion, which leaves the door open to an RS256 assertion.
4. **What the executor does not fill in.** `user.info.response.signature.alg` is never filled in automatically: when
   absent, userinfo is unsigned JSON (nothing to forge, confidentiality relies on TLS), and filling it in would break
   relying parties that expect JSON. It is validated when present. `access.token.signed.response.alg` is not set by
   dynamic registration (absent from the RFC 7591 metadata), but it is checked at runtime.
5. **SAML clients are ignored**: the executor only handles `openid-connect`. SAML has its own controls.

## Consequences

- The migration is driven entirely through the admin API or the console, without a restart
  ([migration guide](../guides/post-quantum-migration.md)).
- Refusals show up in Keycloak events (`CLIENT_UPDATE_ERROR`, `LOGIN_ERROR` with `unauthorized_client`), and are
  therefore visible before the policy is switched on for every client.
- Refresh tokens stay signed with HS512 (the realm's `hmac-generated` key): Keycloak verifies them itself, and a
  512-bit symmetric key is not threatened by Shor.
- The executor does not protect against an administrator who disables the policy: it is a configuration guard rail,
  not a security boundary.
