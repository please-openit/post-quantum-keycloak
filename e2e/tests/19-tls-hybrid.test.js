// Hybrid post-quantum TLS 1.3 key exchange: Keycloak/Quarkus on JDK 25 (:8443, JEP 527 backport) and Envoy 1.40 /
// BoringSSL (:9443 hybrid preferred, :9444 post-quantum only). The negotiated group is read from `openssl s_client`
// (OpenSSL >= 3.5); requests through Envoy carry post-quantum tokens to check header limits.
import { test, describe, before } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRealm, addKeyProvider } from '../lib/admin.js';
import { KEYCLOAK_URL, TEST_USER } from '../lib/config.js';

const CA_FILE = path.join(path.dirname(fileURLToPath(import.meta.url)), '../../deploy/compose/tls/out/ca.pem');
const OPENSSL = process.env.OPENSSL ?? 'openssl';

/** Runs a TLS 1.3 handshake offering only `groups`; returns the negotiated group, or null when the handshake fails. */
function negotiatedGroup(port, groups) {
  let out;
  try {
    out = execFileSync(OPENSSL, ['s_client', '-connect', `localhost:${port}`, '-servername', 'localhost', '-CAfile', CA_FILE,
      '-tls1_3', '-groups', groups, '-verify_return_error'], { input: '', stdio: ['pipe', 'pipe', 'pipe'], timeout: 15000 }).toString();
  } catch (e) {
    out = `${e.stdout ?? ''}${e.stderr ?? ''}`;
    if (/alert|handshake failure|errno/i.test(out) && !/Protocol: TLSv1\.3/.test(out)) return null;
  }
  assert.match(out, /Verify return code: 0 \(ok\)/, 'server certificate verified against the test CA');
  const hybrid = out.match(/Negotiated TLS1\.3 group: (\S+)/);
  if (hybrid) return hybrid[1] === '<NULL>' ? null : hybrid[1];
  const classical = out.match(/Peer Temp Key: ([^,\s]+)/);
  return classical ? classical[1] : null;
}

function get(url, headers = {}) {
  return new Promise((resolve, reject) => {
    https.get(url, { ca: fs.readFileSync(CA_FILE), headers }, (res) => {
      let body = '';
      res.on('data', (c) => { body += c; });
      res.on('end', () => resolve({ status: res.statusCode, body, headers: res.headers }));
    }).on('error', reject);
  });
}

describe('hybrid post-quantum TLS 1.3', () => {
  before(() => {
    assert.ok(fs.existsSync(CA_FILE), 'run `make certs` (or `make up`) first');
    const version = execFileSync(OPENSSL, ['version']).toString();
    const [, major, minor] = version.match(/OpenSSL (\d+)\.(\d+)/) ?? [];
    assert.ok(Number(major) > 3 || (Number(major) === 3 && Number(minor) >= 5), `OpenSSL >= 3.5 required, got ${version}`);
  });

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
