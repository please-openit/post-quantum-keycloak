# Post-quantum passkeys (ML-DSA WebAuthn, experimental)

The `pqc-webauthn` module adds passkeys that sign with **ML-DSA** to Keycloak (COSE `-48` ML-DSA-44, `-49` ML-DSA-65,
`-50` ML-DSA-87, draft-ietf-cose-dilithium). It modifies neither the Keycloak core nor webauthn4j: verification is
written from WebAuthn Level 3, and signatures are verified by the JDK
([ADR 0003](../architecture/0003-webauthn-outside-core.md)).

| Component | Identifier | Role |
|---|---|---|
| Required action | `pqc-webauthn-register` | Registers an ML-DSA passkey (`none` or self-attested `packed` attestation) |
| Authenticator | `pqc-webauthn-authenticator` | Verifies an ML-DSA assertion for an already identified user |
| Credential type | `webauthn-pqc` | Stored separately from classical passkeys, visible and removable in the account console |

**Browser availability.** As of December 2026, no browser and no consumer security key offers ML-DSA for WebAuthn.
This module prepares the ground for the software and hardware authenticators to come. The e2e tests exercise it with a
software authenticator injected into Puppeteer.

## Setup

1. *Authentication → Required actions → Register*: "Post-quantum passkey (ML-DSA) registration", enabled.
2. Create a browser flow (or duplicate `browser`):
   - `Username Password Form` as **REQUIRED**;
   - `Post-quantum passkey (ML-DSA)` as **REQUIRED** (second factor) or **ALTERNATIVE**.

   On first login, a user without a passkey goes through the registration required action. After that, the passkey is
   asked for at every sign-in.
3. Bind this flow to the realm (*Authentication → Bind flow → Browser flow*).

The authenticator **requires an already identified user**. Placing it alone behind a username form would let anyone
who knows a username register their own passkey on first login. A first factor (password, magic link, IdP) must always
come before registration.

### Options

| Where | Option | Default |
|---|---|---|
| Authenticator (execution configuration) | `user-verification-required`: refuse assertions without the UV flag | `false` |
| Server (`--spi-required-action--pqc-webauthn-register--user-verification`) | `preferred` or `required` at registration | `preferred` |
| Server (`--spi-required-action--pqc-webauthn-register--algorithms`) | Accepted COSE identifiers, in order of preference | `-50,-49,-48` |

The RP ID is the host of Keycloak's frontend URL, and the only accepted origin is the frontend origin
(`scheme://host[:port]`). Behind a reverse proxy, the `hostname` option must reflect the public URL.

## Checks performed

These checks are implemented in `PqcWebAuthn`; each is covered by a unit test and, for most of them, by an e2e test:

- `clientDataJSON`:
  - `type` (`webauthn.create` or `webauthn.get`);
  - single-use challenge (authentication session note, removed as soon as the response arrives), compared in constant
    time;
  - exact origin, `crossOrigin` refused.
- `authenticatorData`:
  - `rpIdHash`;
  - UP required, UV when required, BS without BE refused;
  - no trailing bytes, definite-length CBOR only, bounded depth.
- COSE key: `kty` AKP (7), `alg` among the allowed ones, exact size of `pub`, any private or unknown parameter refused.
- Attestation:
  - `none` with an empty `attStmt`;
  - self-attested `packed`, with `alg` equal to the key's and the signature verified with the attested key;
  - `x5c` chains and other formats are refused, as there is no ML-DSA attestation PKI.
- Assertion:
  - pure ML-DSA signature (empty context) over `authenticatorData ‖ SHA-256(clientDataJSON)`;
  - credential belonging to the user;
  - consistent `userHandle`;
  - strictly increasing counter, except for authenticators without a counter (always 0).

Each refusal is logged as an event (`INVALID_REGISTRATION` or `INVALID_USER_CREDENTIALS`) with a stable `reason`
detail: `bad_origin`, `counter_regression`, etc.

## Tests

- `PqcWebAuthnTest`: a Java software authenticator produces valid ceremonies, then faulty ones, field by field.
- `e2e/tests/18-webauthn-pqc.test.js` goes through the real login pages:
  - Puppeteer with `navigator.credentials` replaced by a Node software authenticator (`e2e/lib/webauthn.js`, noble
    keys and signatures, separately encoded CBOR);
  - registration, then sign-ins for ML-DSA-44, -65 and -87, with a check of the stored counter;
  - refusal of a signature by another key, of a foreign origin, of another RP ID, of a replayed challenge, of a
    registration `type`, of a counter that does not increase, of a missing UP flag, of an unknown credential and of a
    forged self-attestation.

## Limitations

- No usernameless sign-in (discoverable credentials, `mediation: conditional`).
- Credential ID uniqueness is only checked for the user, not across the realm (WebAuthn §7.1 step 22 recommends the
  realm). That would need an index on credentials. This is an audit point.
- No hardware attestation verification (AAGUID, MDS): there is neither a PKI nor FIDO metadata for ML-DSA.
- Classical passkeys (native WebAuthn policy) and post-quantum passkeys coexist in separate flows.
