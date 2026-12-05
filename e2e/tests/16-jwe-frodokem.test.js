// Experimental JWE HPKE with FrodoKEM (plain LWE) under private identifiers (ADR 0012). The KEM runs on BouncyCastle
// through lib/frodo.js (no JavaScript FrodoKEM exists), the HPKE key schedule, AEAD and JWE layers in lib/hpke.js.
import { test, before, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRealm, addKeyProvider, api, updateClient } from '../lib/admin.js';
import { fetchJwks, discovery } from '../lib/oidc.js';
import { verifyJws, b64u } from '../lib/jose.js';
import { pqKeyPair, signJws } from '../lib/pq.js';
import { decryptJwe, encryptJwe, hpkeKeyPair } from '../lib/hpke.js';
import { KEYCLOAK_URL, TEST_USER } from '../lib/config.js';

const SIG = 'ML-DSA-87-ES384';
const FRODO = {
  'HPKE-X-FRODO976-AES-KE': { pub: 15632, enc: 15792 },
  'HPKE-X-FRODO976-SHAKE-KE': { pub: 15632, enc: 15792 },
  'HPKE-X-FRODO1344-AES-KE': { pub: 21520, enc: 21696 },
  'HPKE-X-FRODO1344-SHAKE-KE': { pub: 21520, enc: 21696 },
};
const realm = 'e2e-jwe-frodokem';

async function passwordGrant() {
  const res = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'password', client_id: 'rp', client_secret: 'rp-test-secret', scope: 'openid',
      username: TEST_USER.username, password: TEST_USER.password,
    }),
  });
  return { status: res.status, body: await res.json() };
}

async function setClientKeys(publicJwks, attributes = {}) {
  await updateClient(realm, 'rp', {
    attributes: { 'use.jwks.string': 'true', 'use.jwks.url': 'false', 'jwks.string': JSON.stringify({ keys: publicJwks }), ...attributes },
  });
}

describe('JWE HPKE with FrodoKEM (experimental)', () => {
  let realmJwks;

  before(async () => {
    await createRealm(realm, { client: { directAccessGrantsEnabled: true }, realmAttrs: { defaultSignatureAlgorithm: SIG } });
    await addKeyProvider(realm, 'composite-generated', { algorithm: SIG });
    await addKeyProvider(realm, 'hpke-generated', { algorithm: 'HPKE-X-FRODO1344-SHAKE-KE' });
    realmJwks = await fetchJwks(realm);
  });

  test('discovery advertises the four FrodoKEM algorithms for ID token, userinfo and request object', async () => {
    const d = await discovery(realm);
    for (const a of Object.keys(FRODO)) {
      assert.ok(d.id_token_encryption_alg_values_supported.includes(a), a);
      assert.ok(d.userinfo_encryption_alg_values_supported.includes(a), a);
      assert.ok(d.request_object_encryption_alg_values_supported.includes(a), a);
    }
  });

  test('realm JWKS publishes the FrodoKEM-1344 key (21520-byte public key, ~29 KB JWK); config stores only the seed', async () => {
    const k = realmJwks.keys.find((x) => x.alg === 'HPKE-X-FRODO1344-SHAKE-KE');
    assert.equal(k.kty, 'AKP');
    assert.equal(k.use, 'enc');
    assert.equal(b64u.decode(k.pub).length, 21520);
    assert.equal(k.kid, crypto.createHash('sha256').update(JSON.stringify({ alg: k.alg, kty: 'AKP', pub: k.pub })).digest('base64url'));
    assert.ok(JSON.stringify(k).length > 28000);
    const [component] = await api('GET', `/realms/${realm}/components?type=org.keycloak.keys.KeyProvider&name=hpke-generated`);
    for (const values of Object.values(component.config)) for (const v of values) assert.ok(v.length < 2000);
    assert.equal(component.config.pqPrivateKey, undefined, 'the seed is not returned by the admin API');
  });

  for (const [alg, size] of Object.entries(FRODO)) {
    test(`ID token encrypted with ${alg}: decrypted (JS HPKE + BC FrodoKEM) and verified`, async () => {
      const kp = hpkeKeyPair(alg);
      assert.equal(b64u.decode(kp.publicJwk.pub).length, size.pub);
      await setClientKeys([kp.publicJwk], { 'id.token.encrypted.response.alg': alg, 'id.token.encrypted.response.enc': 'A256GCM' });
      const r = await passwordGrant();
      assert.equal(r.status, 200, JSON.stringify(r.body));
      const { header, plaintext } = decryptJwe(r.body.id_token, kp.privateJwk);
      assert.equal(header.alg, alg);
      assert.equal(b64u.decode(header.ek).length, size.enc);
      const jws = await verifyJws(plaintext.toString('ascii'), realmJwks);
      assert.equal(jws.header.alg, SIG);
      assert.equal(jws.payload.preferred_username, TEST_USER.username);
    });
  }

  describe('request object encrypted to the realm FrodoKEM-1344 key', () => {
    const clientSigner = pqKeyPair('ML-DSA-65');

    function requestObject() {
      const now = Math.floor(Date.now() / 1000);
      return signJws(clientSigner, {
        iss: 'rp', aud: `${KEYCLOAK_URL}/realms/${realm}`, iat: now, exp: now + 60, jti: crypto.randomUUID(),
        client_id: 'rp', response_type: 'code', scope: 'openid', redirect_uri: 'http://localhost:3999/callback',
        state: 'st', nonce: 'nn', login_hint: TEST_USER.username,
      });
    }

    async function authorize(request) {
      const res = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/auth`, {
        method: 'POST', redirect: 'manual',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ client_id: 'rp', response_type: 'code', scope: 'openid', request }),
      });
      return { status: res.status, location: res.headers.get('location'), html: await res.text() };
    }

    before(async () => {
      await setClientKeys([clientSigner.publicJwk], {
        'id.token.encrypted.response.alg': '', 'id.token.encrypted.response.enc': '',
        'request.object.signature.alg': 'ML-DSA-65', 'request.object.encryption.alg': 'HPKE-X-FRODO1344-SHAKE-KE',
        'request.object.encryption.enc': 'A256GCM', 'request.object.required': 'request or request_uri',
      });
    });

    test('Keycloak decrypts a ~30 KB request object and applies it', async () => {
      const realmKey = realmJwks.keys.find((k) => k.alg === 'HPKE-X-FRODO1344-SHAKE-KE');
      const jwe = encryptJwe(Buffer.from(requestObject(), 'ascii'), realmKey, { cty: 'JWT' });
      assert.ok(jwe.length > 30000);
      const r = await authorize(jwe);
      assert.equal(r.status, 200, r.location ?? r.html.slice(0, 300));
      assert.match(r.html, new RegExp(`value="${TEST_USER.username}"`));
    });

    test('a tampered encapsulation is refused (implicit rejection gives another CEK key, AEAD fails)', async () => {
      const realmKey = realmJwks.keys.find((k) => k.alg === 'HPKE-X-FRODO1344-SHAKE-KE');
      const [h, ek, iv, ct, tag] = encryptJwe(Buffer.from(requestObject(), 'ascii'), realmKey).split('.');
      const header = JSON.parse(b64u.decode(h).toString('utf8'));
      const enc = b64u.decode(header.ek);
      enc[200] ^= 1;
      header.ek = b64u.encode(enc);
      const r = await authorize([b64u.encode(JSON.stringify(header)), ek, iv, ct, tag].join('.'));
      assert.notEqual(r.status, 200);
    });
  });
});
