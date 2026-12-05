// Hybrid post-quantum TLS 1.3 key exchange: Keycloak/Quarkus on JDK 25 (:8443, JEP 527 backport) and Envoy 1.40 /
// BoringSSL (:9443 hybrid preferred, :9444 post-quantum only). The negotiated group is read from `openssl s_client`
// (OpenSSL >= 3.5); requests through Envoy carry post-quantum tokens to check header limits.
import { test, describe, before } from 'node:test';
import assert from 'node:assert/strict';
import { createRealm, addKeyProvider } from '../lib/admin.js';
import { KEYCLOAK_URL, TEST_USER } from '../lib/config.js';
import { assertTlsPrerequisites, negotiatedGroup, get } from '../lib/tls.js';

describe('hybrid post-quantum TLS 1.3', () => {
  before(assertTlsPrerequisites);

  describe('Keycloak / Quarkus on JDK 25 (:8443)', () => {
    test('X25519MLKEM768 is negotiated when the client offers it first', () => {
      assert.equal(negotiatedGroup(8443, 'X25519MLKEM768'), 'X25519MLKEM768');
      assert.equal(negotiatedGroup(8443, 'X25519MLKEM768:X25519'), 'X25519MLKEM768');
    });

    test('the JDK keeps the key share the client sent first (no server preference, unlike BoringSSL)', () => {
      assert.equal(negotiatedGroup(8443, 'X25519:X25519MLKEM768'), 'X25519');
    });

    test('classical clients still connect (hybrid preferred, not required)', () => {
      assert.equal(negotiatedGroup(8443, 'X25519'), 'X25519');
    });

    test('SecP384r1MLKEM1024 and pure ML-KEM-1024 are not available in the JDK 25 backport', () => {
      assert.equal(negotiatedGroup(8443, 'SecP384r1MLKEM1024'), null);
      assert.equal(negotiatedGroup(8443, 'MLKEM1024'), null);
    });

    test('HTTPS serves the realm (Node negotiates the hybrid group by default)', async () => {
      const r = await get('https://localhost:8443/realms/master');
      assert.equal(r.status, 200);
      assert.equal(JSON.parse(r.body).realm, 'master');
    });
  });

  describe('Envoy 1.40 / BoringSSL', () => {
    test(':9443 hybrid preferred: X25519MLKEM768 first, classical fallback', () => {
      assert.equal(negotiatedGroup(9443, 'X25519:X25519MLKEM768'), 'X25519MLKEM768');
      assert.equal(negotiatedGroup(9443, 'X25519'), 'X25519');
    });

    test(':9444 post-quantum only: X25519MLKEM768 or ML-KEM-1024 (CNSA 2.0), classical clients refused', () => {
      assert.equal(negotiatedGroup(9444, 'X25519MLKEM768'), 'X25519MLKEM768');
      assert.equal(negotiatedGroup(9444, 'MLKEM1024'), 'MLKEM1024');
      assert.equal(negotiatedGroup(9444, 'X25519:P-256:P-384'), null);
    });

    test('a post-quantum access token (~7 KB Bearer header) reaches userinfo through the PQ-only listener', async () => {
      const realm = 'e2e-tls';
      await createRealm(realm, { client: { directAccessGrantsEnabled: true }, realmAttrs: { defaultSignatureAlgorithm: 'ML-DSA-87-ES384' } });
      await addKeyProvider(realm, 'composite-generated', { algorithm: 'ML-DSA-87-ES384' });
      const token = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/token`, {
        method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ grant_type: 'password', client_id: 'rp', client_secret: 'rp-test-secret', scope: 'openid', username: TEST_USER.username, password: TEST_USER.password }),
      }).then((r) => r.json());
      assert.ok(token.access_token.length > 6000, `token of ${token.access_token.length} characters`);
      const r = await get(`https://localhost:9444/realms/${realm}/protocol/openid-connect/userinfo`, { authorization: `Bearer ${token.access_token}` });
      assert.equal(r.status, 200, r.body);
      assert.equal(JSON.parse(r.body).preferred_username, TEST_USER.username);
    });
  });
});
