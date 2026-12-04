// Composite ML-DSA + ECDSA/EdDSA (draft-ietf-jose-pq-composite-sigs-07), checked with the Node implementation
// validated in 05-composite-vectors.
import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRealm, addKeyProvider, api } from '../lib/admin.js';
import { launchBrowser, browserLogin, exchangeCode, fetchJwks, tokenRequest } from '../lib/oidc.js';
import { verifyJws, decodeJws, b64u } from '../lib/jose.js';
import { akpThumbprint, compositeKeyPair, signJws, halfHash, COMPOSITE, ML_DSA } from '../lib/pq.js';
import { KEYCLOAK_URL } from '../lib/config.js';

const HASH = { 'ML-DSA-44-ES256': 'SHA-256', 'ML-DSA-65-ES256': 'SHA-256', 'ML-DSA-65-ES384': 'SHA-384', 'ML-DSA-87-ES384': 'SHA-384', 'ML-DSA-44-Ed25519': 'SHA-512' };
let browser;
before(async () => { browser = await launchBrowser(); });
after(async () => browser?.close());

for (const alg of Object.keys(COMPOSITE)) {
  describe(`realm signing with ${alg}`, () => {
    const realm = `e2e-${alg.toLowerCase()}`;
    let tokens, jwks, login;

    before(async () => {
      await createRealm(realm, { realmAttrs: { defaultSignatureAlgorithm: alg } });
      await addKeyProvider(realm, 'composite-generated', { algorithm: alg });
      login = await browserLogin(browser, realm);
      tokens = await exchangeCode(realm, login);
      jwks = await fetchJwks(realm);
    });

    test('JWKS: AKP composite key, kid = thumbprint, x5c present', () => {
      const k = jwks.keys.find((x) => x.alg === alg);
      assert.equal(k.kty, 'AKP');
      assert.equal(k.kid, akpThumbprint(k));
      assert.equal(k.x5c.length, 1);
    });

    test('tokens verify with the independent composite implementation', async () => {
      const id = await verifyJws(tokens.id_token, jwks);
      assert.equal(id.header.alg, alg);
      assert.equal(id.payload.at_hash, halfHash(tokens.access_token, HASH[alg]));
      await verifyJws(tokens.access_token, jwks);
    });

    test('Keycloak accepts its own composite tokens (userinfo, refresh)', async () => {
      const r = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/userinfo`, {
        headers: { authorization: `Bearer ${tokens.access_token}` },
      });
      assert.equal(r.status, 200);
      const refreshed = await tokenRequest(realm, {
        grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: 'rp', client_secret: 'rp-test-secret',
      });
      assert.equal(decodeJws(refreshed.id_token).header.alg, alg);
    });

    test('stripping the classical signature is detected (downgrade to ML-DSA only)', async () => {
      const [h, p, s] = tokens.access_token.split('.');
      const mldsaLen = ML_DSA[COMPOSITE[alg].mldsa].lengths.signature;
      const stripped = b64u.encode(b64u.decode(s).subarray(0, mldsaLen));
      const r = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/userinfo`, {
        headers: { authorization: `Bearer ${h}.${p}.${stripped}` },
      });
      assert.equal(r.status, 401);
    });
  });
}

describe('imported composite key (draft-07 A.1 ML-DSA-87-ES384 example)', () => {
  const realm = 'e2e-composite-imported';
  const vector = JSON.parse(readFileSync(new URL('../fixtures/draft-jose-pq-composite-sigs-07-vectors.json', import.meta.url)))
    .find((v) => v.jwk.alg === 'ML-DSA-87-ES384');

  test('JWKS publishes the example key with the example kid', async () => {
    await createRealm(realm);
    const { kid, ...privateJwk } = vector.jwk;
    await addKeyProvider(realm, 'composite-imported', { privateJwk: JSON.stringify(privateJwk) });
    const k = (await fetchJwks(realm)).keys.find((x) => x.alg === 'ML-DSA-87-ES384');
    assert.equal(k.pub, vector.jwk.pub);
    assert.equal(k.kid, vector.jwk.kid);
  });
});

describe('private_key_jwt with an ML-DSA-87-ES384 client key', () => {
  const realm = 'e2e-composite-client';
  const kp = compositeKeyPair('ML-DSA-87-ES384');
  const tokenUrl = `${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/token`;
  const claims = () => ({ iss: 'pq-client', sub: 'pq-client', aud: tokenUrl, jti: crypto.randomUUID(), exp: Math.floor(Date.now() / 1000) + 60 });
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
        'token.endpoint.auth.signing.alg': 'ML-DSA-87-ES384',
      },
    });
  });

  test('an assertion signed with both components is accepted', async () => {
    const r = await clientCredentials(signJws(kp, claims(), { typ: 'JWT' }));
    assert.equal(r.status, 200, await r.clone().text());
  });

  test('an assertion whose classical component is stripped is refused', async () => {
    const [h, p, s] = signJws(kp, claims(), { typ: 'JWT' }).split('.');
    const stripped = b64u.encode(b64u.decode(s).subarray(0, ML_DSA['ML-DSA-87'].lengths.signature));
    const r = await clientCredentials(`${h}.${p}.${stripped}`);
    assert.match((await r.json()).error, /^(invalid|unauthorized)_client$/);
  });
});
