// ML-DSA (RFC 9964) realm keys and client keys, verified by an independent implementation (@noble/post-quantum).
import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRealm, addKeyProvider, updateRealm, api } from '../lib/admin.js';
import { launchBrowser, browserLogin, exchangeCode, fetchJwks, tokenRequest, discovery } from '../lib/oidc.js';
import { verifyJws, decodeJws } from '../lib/jose.js';
import { akpThumbprint, mlDsaKeyPair, signJws, halfHash } from '../lib/pq.js';
import { KEYCLOAK_URL } from '../lib/config.js';

const HASH = { 'ML-DSA-44': 'SHA-256', 'ML-DSA-65': 'SHA-384', 'ML-DSA-87': 'SHA-512' };
const SIG_LEN = { 'ML-DSA-44': 2420, 'ML-DSA-65': 3309, 'ML-DSA-87': 4627 };
let browser;

before(async () => { browser = await launchBrowser(); });
after(async () => browser?.close());

for (const alg of ['ML-DSA-87', 'ML-DSA-65', 'ML-DSA-44']) {
  describe(`realm signing with ${alg}`, () => {
    const realm = `e2e-${alg.toLowerCase()}`;
    let tokens, jwks, login;

    before(async () => {
      await createRealm(realm, { realmAttrs: { defaultSignatureAlgorithm: alg } });
      await addKeyProvider(realm, 'ml-dsa-generated', { algorithm: alg });
      login = await browserLogin(browser, realm);
      tokens = await exchangeCode(realm, login);
      jwks = await fetchJwks(realm);
    });

    test('JWKS publishes an AKP key whose kid is its RFC 9964 thumbprint', () => {
      const keys = jwks.keys.filter((k) => k.alg === alg);
      assert.equal(keys.length, 1);
      const [k] = keys;
      assert.equal(k.kty, 'AKP');
      assert.equal(k.use, 'sig');
      assert.equal(k.priv, undefined, 'private member must never be published');
      assert.equal(k.kid, akpThumbprint(k));
      assert.ok(Array.isArray(k.x5c) && k.x5c.length === 1, 'self-signed certificate in x5c');
    });

    test('discovery advertises the algorithm', async () => {
      const d = await discovery(realm);
      for (const m of ['id_token_signing_alg_values_supported', 'userinfo_signing_alg_values_supported',
        'request_object_signing_alg_values_supported', 'token_endpoint_auth_signing_alg_values_supported']) {
        assert.ok(d[m].includes(alg), `${m} lacks ${alg}`);
      }
    });

    test('id_token and access_token verify with @noble/post-quantum', async () => {
      const id = await verifyJws(tokens.id_token, jwks);
      assert.equal(id.header.alg, alg);
      assert.equal(id.signature.length, SIG_LEN[alg]);
      assert.equal(id.payload.nonce, login.nonce);
      assert.equal(id.payload.at_hash, halfHash(tokens.access_token, HASH[alg]));
      const at = await verifyJws(tokens.access_token, jwks);
      assert.equal(at.header.alg, alg);
      assert.equal(at.payload.preferred_username, 'alice');
    });

    test('Keycloak accepts its own PQ tokens: userinfo, introspection, refresh', async () => {
      const ui = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/userinfo`, {
        headers: { authorization: `Bearer ${tokens.access_token}` },
      });
      assert.equal(ui.status, 200);
      assert.equal((await ui.json()).preferred_username, 'alice');

      const intro = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/token/introspect`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token: tokens.access_token, client_id: 'rp', client_secret: 'rp-test-secret' }),
      });
      assert.equal((await intro.json()).active, true);

      const refreshed = await tokenRequest(realm, {
        grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: 'rp', client_secret: 'rp-test-secret',
      });
      assert.equal(decodeJws(refreshed.access_token).header.alg, alg);
      await verifyJws(refreshed.id_token, jwks);
    });

    test('a token whose signature is altered is rejected by userinfo', async () => {
      const [h, p, s] = tokens.access_token.split('.');
      const sig = Buffer.from(s, 'base64url');
      sig[100] ^= 1;
      const r = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/userinfo`, {
        headers: { authorization: `Bearer ${h}.${p}.${sig.toString('base64url')}` },
      });
      assert.equal(r.status, 401);
    });

    test('RP-initiated logout accepts the PQ id_token_hint (POST)', async () => {
      const r = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/logout`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ id_token_hint: tokens.id_token, client_id: 'rp' }),
        redirect: 'manual',
      });
      const body = await r.text();
      assert.ok(r.status < 400, `status ${r.status}`);
      assert.doesNotMatch(body, /id_token_hint/i);
    });
  });
}

describe('imported ML-DSA key', () => {
  const realm = 'e2e-ml-dsa-imported';
  const kp = mlDsaKeyPair('ML-DSA-87');

  before(async () => {
    await createRealm(realm, { realmAttrs: { defaultSignatureAlgorithm: 'ML-DSA-87' } });
    await addKeyProvider(realm, 'ml-dsa-imported', { privateJwk: JSON.stringify(kp.privateJwk) });
  });

  test('JWKS exposes the imported public key under its thumbprint', async () => {
    const jwks = await fetchJwks(realm);
    const k = jwks.keys.find((x) => x.alg === 'ML-DSA-87');
    assert.equal(k.pub, kp.publicJwk.pub);
    assert.equal(k.kid, kp.publicJwk.kid);
  });

  test('the private JWK is masked by the admin API', async () => {
    const comps = await api('GET', `/realms/${realm}/components?type=org.keycloak.keys.KeyProvider`);
    const c = comps.find((x) => x.providerId === 'ml-dsa-imported');
    assert.notEqual(c.config.privateJwk[0], JSON.stringify(kp.privateJwk));
    assert.ok(!JSON.stringify(comps).includes(kp.privateJwk.priv));
  });

  test('a private JWK whose pub does not match priv is refused', async () => {
    const other = mlDsaKeyPair('ML-DSA-87');
    await assert.rejects(addKeyProvider(realm, 'ml-dsa-imported', { privateJwk: JSON.stringify({ ...kp.privateJwk, pub: other.publicJwk.pub }) }, 'forged'),
      /400/);
  });
});

describe('private_key_jwt with an ML-DSA-65 client key', () => {
  const realm = 'e2e-ml-dsa-client';
  const kp = mlDsaKeyPair('ML-DSA-65');
  const tokenUrl = `${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/token`;
  const assertion = (keyPair, extra = {}) => signJws(keyPair, {
    iss: 'pq-client', sub: 'pq-client', aud: tokenUrl, jti: crypto.randomUUID(),
    iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 60, ...extra,
  }, { typ: 'JWT' });
  const clientCredentials = (jwt) => fetch(tokenUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'client_credentials', client_id: 'pq-client',
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer', client_assertion: jwt,
    }),
  });

  before(async () => {
    await createRealm(realm);
    await api('POST', `/realms/${realm}/clients`, {
      clientId: 'pq-client', protocol: 'openid-connect', publicClient: false, serviceAccountsEnabled: true,
      standardFlowEnabled: false, clientAuthenticatorType: 'client-jwt',
      attributes: {
        'use.jwks.string': 'true', 'jwks.string': JSON.stringify({ keys: [kp.publicJwk] }),
        'token.endpoint.auth.signing.alg': 'ML-DSA-65',
      },
    });
  });

  test('a client assertion signed by the registered key is accepted', async () => {
    const r = await clientCredentials(assertion(kp));
    assert.equal(r.status, 200, await r.clone().text());
    assert.ok((await r.json()).access_token);
  });

  test('a client assertion signed by another ML-DSA-65 key is refused', async () => {
    const other = mlDsaKeyPair('ML-DSA-65');
    other.publicJwk.kid = kp.publicJwk.kid;
    const r = await clientCredentials(assertion(other));
    // Keycloak answers 400 or 401 depending on where the client authentication fails.
    assert.ok([400, 401].includes(r.status), `status ${r.status}`);
    assert.match((await r.json()).error, /^(invalid|unauthorized)_client$/);
  });

  test('the same key announced as ML-DSA-44 is refused (algorithm confusion)', async () => {
    const forged = signJws(kp, { iss: 'pq-client', sub: 'pq-client', aud: tokenUrl, jti: crypto.randomUUID(), exp: Math.floor(Date.now() / 1000) + 60 },
      { alg: 'ML-DSA-44', typ: 'JWT' });
    const r = await clientCredentials(forged);
    assert.ok([400, 401].includes(r.status));
  });
});
