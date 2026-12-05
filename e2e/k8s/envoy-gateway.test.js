// Envoy Gateway on kind (deploy/k8s, `make k8s-up`): the ClientTrafficPolicy `ecdhCurves` list reaches BoringSSL and
// Keycloak behind the Gateway issues post-quantum tokens under its public HTTPS URL. Run with `make k8s-e2e`, which
// points KEYCLOAK_URL at https://localhost:10443 and trusts the test CA. Kept out of tests/ so `make e2e` needs no kind.
import { test, describe, before } from 'node:test';
import assert from 'node:assert/strict';
import { createRealm, addKeyProvider } from '../lib/admin.js';
import { KEYCLOAK_URL, TEST_USER } from '../lib/config.js';
import { assertTlsPrerequisites, negotiatedGroup, get } from '../lib/tls.js';

const PORT = 10443;

describe('Envoy Gateway with hybrid post-quantum TLS (kind, :10443)', () => {
  before(() => {
    assertTlsPrerequisites();
    assert.equal(KEYCLOAK_URL, `https://localhost:${PORT}`, 'run through `make k8s-e2e`');
  });

  test('X25519MLKEM768 is negotiated, and preferred by the server even when the client offers X25519 first', () => {
    assert.equal(negotiatedGroup(PORT, 'X25519MLKEM768'), 'X25519MLKEM768');
    assert.equal(negotiatedGroup(PORT, 'X25519:X25519MLKEM768'), 'X25519MLKEM768');
  });

  test('classical clients fall back to X25519 or P-384, as listed in ecdhCurves', () => {
    assert.equal(negotiatedGroup(PORT, 'X25519'), 'X25519');
    assert.equal(negotiatedGroup(PORT, 'P-384'), 'ECDH');
  });

  test('groups absent from ecdhCurves are refused (MLKEM1024 is only enabled on the compose :9444 listener)', () => {
    assert.equal(negotiatedGroup(PORT, 'MLKEM1024'), null);
    assert.equal(negotiatedGroup(PORT, 'SecP384r1MLKEM1024'), null);
  });

  test('Keycloak behind the Gateway publishes its HTTPS issuer (X-Forwarded-* headers)', async () => {
    const r = await get(`${KEYCLOAK_URL}/realms/master/.well-known/openid-configuration`);
    assert.equal(r.status, 200);
    assert.equal(JSON.parse(r.body).issuer, `https://localhost:${PORT}/realms/master`);
  });

  test('a composite ML-DSA-87-ES384 access token is issued and accepted by userinfo through the Gateway', async () => {
    const realm = 'e2e-gateway';
    await createRealm(realm, { realmAttrs: { defaultSignatureAlgorithm: 'ML-DSA-87-ES384' } });
    await addKeyProvider(realm, 'composite-generated', { algorithm: 'ML-DSA-87-ES384' });
    const token = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/token`, {
      method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'password', client_id: 'rp', client_secret: 'rp-test-secret', scope: 'openid', username: TEST_USER.username, password: TEST_USER.password }),
    }).then((r) => r.json());
    assert.equal(JSON.parse(Buffer.from(token.access_token.split('.')[0], 'base64url')).alg, 'ML-DSA-87-ES384');
    assert.equal(JSON.parse(Buffer.from(token.access_token.split('.')[1], 'base64url')).iss, `https://localhost:${PORT}/realms/${realm}`);
    const r = await get(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/userinfo`, { authorization: `Bearer ${token.access_token}` });
    assert.equal(r.status, 200, r.body);
    assert.equal(JSON.parse(r.body).preferred_username, TEST_USER.username);
  });
});
