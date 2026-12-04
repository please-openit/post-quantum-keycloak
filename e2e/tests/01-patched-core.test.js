// Patch 0001 (JWS alg kept as a string): tokens whose "alg" is outside Keycloak's built-in enum must be
// rejected cleanly (401/400), not crash Jackson deserialisation into a 500. No PQ provider is involved here.
import { test, before } from 'node:test';
import assert from 'node:assert/strict';
import { createRealm, updateClient } from '../lib/admin.js';
import { KEYCLOAK_URL } from '../lib/config.js';
import { b64u } from '../lib/jose.js';

const REALM = 'e2e-patched-core';
const forged = (alg) => [
  b64u.encode(JSON.stringify({ alg, typ: 'JWT', kid: 'nope' })),
  b64u.encode(JSON.stringify({ iss: `${KEYCLOAK_URL}/realms/${REALM}`, sub: 'x', exp: Math.floor(Date.now() / 1000) + 60 })),
  b64u.encode('not-a-signature'),
].join('.');

before(async () => {
  await createRealm(REALM);
  // client-jwt makes the token endpoint parse the assertion header (JWSInput -> JWSHeader).
  await updateClient(REALM, 'rp', { clientAuthenticatorType: 'client-jwt', serviceAccountsEnabled: true });
});

for (const alg of ['ML-DSA-87', 'ML-DSA-87-ES384', 'SLH-DSA-SHA2-128s', 'XX-UNKNOWN']) {
  test(`userinfo rejects a bearer token with alg=${alg} with 401`, async () => {
    const r = await fetch(`${KEYCLOAK_URL}/realms/${REALM}/protocol/openid-connect/userinfo`, {
      headers: { authorization: `Bearer ${forged(alg)}` },
    });
    assert.equal(r.status, 401);
  });

  test(`client assertion with alg=${alg} is refused as a client authentication error`, async () => {
    const r = await fetch(`${KEYCLOAK_URL}/realms/${REALM}/protocol/openid-connect/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'client_credentials', client_id: 'rp',
        client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
        client_assertion: forged(alg),
      }),
    });
    assert.ok([400, 401].includes(r.status), `status ${r.status}`);
    assert.match((await r.json()).error, /^(invalid|unauthorized)_client$/);
  });
}
