// SLH-DSA (FIPS 205, draft-ietf-cose-sphincs-plus) realm and client keys, verified with @noble/post-quantum.
import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRealm, addKeyProvider, api } from '../lib/admin.js';
import { launchBrowser, browserLogin, exchangeCode, fetchJwks, tokenRequest } from '../lib/oidc.js';
import { verifyJws, decodeJws } from '../lib/jose.js';
import { akpThumbprint, pqKeyPair, signJws, halfHash } from '../lib/pq.js';
import { KEYCLOAK_URL } from '../lib/config.js';

let browser;
before(async () => { browser = await launchBrowser(); });
after(async () => browser?.close());

const userinfo = (realm, accessToken, { viaBody = false } = {}) => fetch(
  `${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/userinfo`,
  viaBody
    ? { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ access_token: accessToken }) }
    : { headers: { authorization: `Bearer ${accessToken}` } },
);

// Category 1, registered by the draft: full browser flow.
for (const alg of ['SLH-DSA-SHA2-128s', 'SLH-DSA-SHAKE-128s']) {
  describe(`realm signing with ${alg}`, () => {
    const realm = `e2e-${alg.toLowerCase()}`;
    let tokens, jwks, login;

    before(async () => {
      await createRealm(realm, { realmAttrs: { defaultSignatureAlgorithm: alg } });
      await addKeyProvider(realm, 'slh-dsa-generated', { algorithm: alg });
      login = await browserLogin(browser, realm);
      tokens = await exchangeCode(realm, login);
      jwks = await fetchJwks(realm);
    });

    test('JWKS publishes the AKP key (32-byte pub) under its thumbprint', () => {
      const k = jwks.keys.find((x) => x.alg === alg);
      assert.equal(k.kty, 'AKP');
      assert.equal(Buffer.from(k.pub, 'base64url').length, 32);
      assert.equal(k.kid, akpThumbprint(k));
      assert.equal(k.priv, undefined);
    });

    test('tokens verify with @noble/post-quantum; signature is 7856 bytes', async () => {
      const id = await verifyJws(tokens.id_token, jwks);
      assert.equal(id.header.alg, alg);
      assert.equal(id.signature.length, 7856);
      assert.equal(id.payload.at_hash, halfHash(tokens.access_token, 'SHA-256'));
      await verifyJws(tokens.access_token, jwks);
    });

    test('Keycloak accepts its own SLH-DSA tokens (userinfo with Bearer header, refresh)', async () => {
      const r = await userinfo(realm, tokens.access_token);
      assert.equal(r.status, 200);
      const refreshed = await tokenRequest(realm, {
        grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: 'rp', client_secret: 'rp-test-secret',
      });
      assert.equal(decodeJws(refreshed.access_token).header.alg, alg);
    });
  });
}

// Category 5, experimental identifiers: tokens of 40 to 66 kB.
for (const alg of ['SLH-DSA-SHAKE-256f', 'SLH-DSA-SHA2-256s']) {
  describe(`realm signing with ${alg} (experimental)`, () => {
    const realm = `e2e-${alg.toLowerCase()}`;
    let tokens, jwks;

    before(async () => {
      await createRealm(realm, {
        realmAttrs: { defaultSignatureAlgorithm: alg },
        client: { serviceAccountsEnabled: true },
      });
      await addKeyProvider(realm, 'slh-dsa-generated', { algorithm: alg });
      tokens = await tokenRequest(realm, { grant_type: 'client_credentials', client_id: 'rp', client_secret: 'rp-test-secret' });
      jwks = await fetchJwks(realm);
    });

    test('access token verifies with @noble/post-quantum', async () => {
      const at = await verifyJws(tokens.access_token, jwks);
      assert.equal(at.header.alg, alg);
      assert.equal(Buffer.from(jwks.keys.find((k) => k.alg === alg).pub, 'base64url').length, 64);
    });

    test('the token is accepted when sent in the request body (RFC 6750 §2.2)', async () => {
      const r = await userinfo(realm, tokens.access_token, { viaBody: true });
      assert.ok([200, 403].includes(r.status), `status ${r.status}`); // 403: service account has no openid scope
      assert.notEqual(r.status, 401);
    });

    test('Bearer header: accepted below the 64 KiB HTTP header limit, 431 above', async () => {
      const r = await userinfo(realm, tokens.access_token);
      if (tokens.access_token.length > 65536) assert.equal(r.status, 431);
      else assert.notEqual(r.status, 431);
    });

    test('token size is reported (header limits, see guide)', () => {
      const size = tokens.access_token.length;
      assert.ok(size > 40000, `size ${size}`);
      console.log(`# ${alg} access token: ${size} characters`);
    });
  });
}

describe('imported SLH-DSA key from the draft example', () => {
  const realm = 'e2e-slh-dsa-imported';
  const jwk = {
    kty: 'AKP', alg: 'SLH-DSA-SHA2-128s',
    priv: 'P1d2M4reQEEt09DkH_hmBUPH5mb12TZkfdp6rs2oXjmDHSYmLJWnKQZRp2I6JmQaXPjlAQXhaDtlSspnzER1ag',
    pub: 'gx0mJiyVpykGUadiOiZkGlz45QEF4Wg7ZUrKZ8xEdWo',
  };

  before(async () => {
    await createRealm(realm);
  });

  test('JWKS exposes the example public key', async () => {
    await addKeyProvider(realm, 'slh-dsa-imported', { privateJwk: JSON.stringify(jwk) });
    const k = (await fetchJwks(realm)).keys.find((x) => x.alg === 'SLH-DSA-SHA2-128s');
    assert.equal(k.pub, jwk.pub);
  });

  test('a private key whose PK.root was altered is refused', async () => {
    const priv = Buffer.from(jwk.priv, 'base64url');
    priv[63] ^= 1;
    await assert.rejects(addKeyProvider(realm, 'slh-dsa-imported',
      { privateJwk: JSON.stringify({ ...jwk, pub: undefined, priv: priv.toString('base64url') }) }, 'forged'), /400/);
  });
});

describe('private_key_jwt with an SLH-DSA-SHAKE-128s client key', () => {
  const realm = 'e2e-slh-dsa-client';
  const kp = pqKeyPair('SLH-DSA-SHAKE-128s');
  const tokenUrl = `${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/token`;
  const assertion = (keyPair) => signJws(keyPair, {
    iss: 'pq-client', sub: 'pq-client', aud: tokenUrl, jti: crypto.randomUUID(), exp: Math.floor(Date.now() / 1000) + 60,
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
        'token.endpoint.auth.signing.alg': 'SLH-DSA-SHAKE-128s',
      },
    });
  });

  test('the client JWK (parsed through the AKP codec) authenticates the client', async () => {
    const r = await clientCredentials(assertion(kp));
    assert.equal(r.status, 200, await r.clone().text());
  });

  test('an assertion signed by another key is refused', async () => {
    const other = pqKeyPair('SLH-DSA-SHAKE-128s');
    other.publicJwk.kid = kp.publicJwk.kid;
    const r = await clientCredentials(assertion(other));
    assert.match((await r.json()).error, /^(invalid|unauthorized)_client$/);
  });
});
