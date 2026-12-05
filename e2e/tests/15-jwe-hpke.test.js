// JWE with HPKE and post-quantum KEMs (draft-ietf-jose-hpke-encrypt-22 Key Encryption, draft-ietf-jose-hpke-pq-pqt-02):
// encrypted ID tokens and userinfo decrypted by the independent JavaScript implementation (lib/hpke.js, validated
// against the draft vectors in 06-hpke-vectors), and request objects encrypted to the realm's HPKE key.
import { test, before, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRealm, addKeyProvider, api, updateClient } from '../lib/admin.js';
import { fetchJwks, discovery } from '../lib/oidc.js';
import { verifyJws, decodeJws, b64u } from '../lib/jose.js';
import { pqKeyPair, signJws } from '../lib/pq.js';
import { decryptJwe, encryptJwe, hpkeKeyPair } from '../lib/hpke.js';
import { KEYCLOAK_URL, TEST_USER } from '../lib/config.js';

const SIG = 'ML-DSA-87-ES384';
const ALGS = ['HPKE-8-KE', 'HPKE-9-KE', 'HPKE-10-KE', 'HPKE-12-KE', 'HPKE-13-KE'];
const realm = 'e2e-jwe-hpke';

async function passwordGrant(clientId = 'rp') {
  const res = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'password', client_id: clientId, client_secret: 'rp-test-secret', scope: 'openid',
      username: TEST_USER.username, password: TEST_USER.password,
    }),
  });
  return { status: res.status, body: await res.json() };
}

/** Publishes the client's public keys inline (jwks.string), as a relying party would with its JWKS. */
async function setClientKeys(publicJwks, attributes = {}) {
  await updateClient(realm, 'rp', {
    attributes: { 'use.jwks.string': 'true', 'use.jwks.url': 'false', 'jwks.string': JSON.stringify({ keys: publicJwks }), ...attributes },
  });
}

describe('JWE HPKE (post-quantum KEMs)', () => {
  let realmJwks;
  const clientSigner = pqKeyPair('ML-DSA-65');

  before(async () => {
    await createRealm(realm, { client: { directAccessGrantsEnabled: true }, realmAttrs: { defaultSignatureAlgorithm: SIG } });
    await addKeyProvider(realm, 'composite-generated', { algorithm: SIG });
    await addKeyProvider(realm, 'hpke-generated', { algorithm: 'HPKE-10-KE' });
    realmJwks = await fetchJwks(realm);
  });

  test('discovery advertises the HPKE Key Encryption algorithms', async () => {
    const d = await discovery(realm);
    for (const a of ALGS) {
      assert.ok(d.id_token_encryption_alg_values_supported.includes(a), `id_token ${a}`);
      assert.ok(d.userinfo_encryption_alg_values_supported.includes(a), `userinfo ${a}`);
      assert.ok(d.request_object_encryption_alg_values_supported.includes(a), `request object ${a}`);
    }
    assert.ok(!d.id_token_encryption_alg_values_supported.includes('HPKE-10'), 'integrated mode is not exposed');
  });

  test('realm JWKS publishes the HPKE key as an AKP encryption key', () => {
    const k = realmJwks.keys.find((x) => x.alg === 'HPKE-10-KE');
    assert.equal(k.kty, 'AKP');
    assert.equal(k.use, 'enc');
    assert.equal(b64u.decode(k.pub).length, 1568 + 97);
    assert.equal(k.kid, crypto.createHash('sha256').update(JSON.stringify({ alg: k.alg, kty: 'AKP', pub: k.pub })).digest('base64url'));
    assert.equal(k.priv, undefined);
  });

  for (const alg of ALGS) {
    test(`ID token encrypted with ${alg}: decrypted and verified independently`, async () => {
      const kp = hpkeKeyPair(alg);
      await setClientKeys([kp.publicJwk], { 'id.token.encrypted.response.alg': alg, 'id.token.encrypted.response.enc': 'A256GCM' });
      const r = await passwordGrant();
      assert.equal(r.status, 200, JSON.stringify(r.body));
      const parts = r.body.id_token.split('.');
      assert.equal(parts.length, 5, 'compact JWE');
      const { header, plaintext } = decryptJwe(r.body.id_token, kp.privateJwk);
      assert.equal(header.alg, alg);
      assert.equal(header.enc, 'A256GCM');
      assert.equal(header.kid, kp.publicJwk.kid);
      assert.ok(header.ek, 'ek header parameter');
      const jws = await verifyJws(plaintext.toString('ascii'), realmJwks);
      assert.equal(jws.header.alg, SIG);
      assert.equal(jws.payload.preferred_username, TEST_USER.username);
      // the access token stays a signed JWT
      assert.equal(r.body.access_token.split('.').length, 3);
    });
  }

  test('a ciphertext produced for one key cannot be opened with another key of the same algorithm', async () => {
    const kp = hpkeKeyPair('HPKE-10-KE');
    await setClientKeys([kp.publicJwk], { 'id.token.encrypted.response.alg': 'HPKE-10-KE', 'id.token.encrypted.response.enc': 'A256GCM' });
    const { body } = await passwordGrant();
    assert.throws(() => decryptJwe(body.id_token, hpkeKeyPair('HPKE-10-KE').privateJwk));
  });

  test('userinfo signed (composite) then encrypted (HPKE-9-KE, X-Wing)', async () => {
    const kp = hpkeKeyPair('HPKE-9-KE');
    await setClientKeys([kp.publicJwk], {
      'id.token.encrypted.response.alg': '', 'id.token.encrypted.response.enc': '',
      'user.info.response.signature.alg': SIG, 'user.info.encrypted.response.alg': 'HPKE-9-KE', 'user.info.encrypted.response.enc': 'A128GCM',
    });
    const { body } = await passwordGrant();
    const res = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/userinfo`, { headers: { authorization: `Bearer ${body.access_token}` } });
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /application\/jwt/);
    const { header, plaintext } = decryptJwe(await res.text(), kp.privateJwk);
    assert.equal(header.enc, 'A128GCM');
    const jws = await verifyJws(plaintext.toString('ascii'), realmJwks);
    assert.equal(jws.payload.email, TEST_USER.email);
    await updateClient(realm, 'rp', { attributes: { 'user.info.response.signature.alg': '', 'user.info.encrypted.response.alg': '', 'user.info.encrypted.response.enc': '' } });
  });

  describe('request object signed with ML-DSA-65 and encrypted to the realm (HPKE-10-KE)', () => {
    const authEndpoint = `${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/auth`;

    function requestObject(claims = {}) {
      const now = Math.floor(Date.now() / 1000);
      return signJws(clientSigner, {
        iss: 'rp', aud: `${KEYCLOAK_URL}/realms/${realm}`, iat: now, exp: now + 60, jti: crypto.randomUUID(),
        client_id: 'rp', response_type: 'code', scope: 'openid', redirect_uri: 'http://localhost:3999/callback',
        state: 'st', nonce: 'nn', login_hint: TEST_USER.username, ...claims,
      });
    }

    /** POSTs the authorization request (an encrypted request object is too long for a GET line). */
    async function authorize(request) {
      const res = await fetch(authEndpoint, {
        method: 'POST', redirect: 'manual',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ client_id: 'rp', response_type: 'code', scope: 'openid', request }),
      });
      return { status: res.status, location: res.headers.get('location'), html: await res.text() };
    }

    before(async () => {
      await setClientKeys([clientSigner.publicJwk], {
        'id.token.encrypted.response.alg': '', 'id.token.encrypted.response.enc': '',
        'request.object.signature.alg': 'ML-DSA-65', 'request.object.encryption.alg': 'HPKE-10-KE',
        'request.object.encryption.enc': 'A256GCM', 'request.object.required': 'request or request_uri',
      });
    });

    test('Keycloak decrypts and applies it (login_hint pre-fills the login form)', async () => {
      const realmKey = realmJwks.keys.find((k) => k.alg === 'HPKE-10-KE');
      const jwe = encryptJwe(Buffer.from(requestObject(), 'ascii'), realmKey, { cty: 'JWT' });
      const r = await authorize(jwe);
      assert.equal(r.status, 200, r.location ?? r.html.slice(0, 300));
      assert.match(r.html, new RegExp(`id="username"[^>]*value="${TEST_USER.username}"|value="${TEST_USER.username}"[^>]*id="username"`));
    });

    test('a request object encrypted to another key is refused', async () => {
      const foreign = hpkeKeyPair('HPKE-10-KE').publicJwk;
      const r = await authorize(encryptJwe(Buffer.from(requestObject(), 'ascii'), { ...foreign, kid: realmJwks.keys.find((k) => k.alg === 'HPKE-10-KE').kid }));
      assert.notEqual(r.status, 200);
    });

    // Upstream behaviour (AuthzEndpointRequestObjectParser): request.object.encryption.alg only constrains a JWE when one
    // is sent; a signed-only request object is still accepted. Documented in docs/guides/jwe-hpke.md as an
    // encryption downgrade to keep in mind; this test pins the behaviour so that a change is noticed.
    test('upstream: a signed-only request object is still accepted (encryption is not mandatory)', async () => {
      const r = await authorize(requestObject());
      assert.equal(r.status, 200);
    });

    test('a request object encrypted with another HPKE algorithm than the configured one is refused', async () => {
      const kp = hpkeKeyPair('HPKE-13-KE');
      const r = await authorize(encryptJwe(Buffer.from(requestObject(), 'ascii'), kp.publicJwk));
      assert.notEqual(r.status, 200);
    });

    test('a tampered ciphertext is refused', async () => {
      const realmKey = realmJwks.keys.find((k) => k.alg === 'HPKE-10-KE');
      const [h, ek, iv, ct, tag] = encryptJwe(Buffer.from(requestObject(), 'ascii'), realmKey).split('.');
      const bad = b64u.decode(ct);
      bad[5] ^= 1;
      const r = await authorize([h, ek, iv, b64u.encode(bad), tag].join('.'));
      assert.notEqual(r.status, 200);
    });
  });
});
