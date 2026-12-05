// Sizes of real Keycloak artefacts per signature algorithm (tokens, JWKS entry, logout URL, cookies) and the HTTP
// limits they meet: Keycloak 26.8.2 sets quarkus.http.limits max-initial-line-length=32779, max-header-size=65535,
// max-form-attribute-size=131072. Writes reports/sizes.json and reports/sizes.md (used by docs/benchmarks).
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRealm, addKeyProvider } from '../lib/admin.js';
import { tokenRequest, fetchJwks, launchBrowser, browserLogin } from '../lib/oidc.js';
import { KEYCLOAK_URL, TEST_USER } from '../lib/config.js';

const REPORTS = path.join(path.dirname(fileURLToPath(import.meta.url)), '../reports');

// [algorithm, key provider, expected HTTP behaviour on stock Keycloak]
const CASES = [
  ['RS256', null],
  ['ES384', ['ecdsa-generated', { ecdsaEllipticCurveKey: 'P-384' }]],
  ['ML-DSA-44', ['ml-dsa-generated']],
  ['ML-DSA-65', ['ml-dsa-generated']],
  ['ML-DSA-87', ['ml-dsa-generated']],
  ['ML-DSA-87-ES384', ['composite-generated']],
  ['SLH-DSA-SHA2-128s', ['slh-dsa-generated']],
  ['SLH-DSA-SHA2-256s', ['slh-dsa-generated']],
  ['SLH-DSA-SHAKE-256f', ['slh-dsa-generated']],
];

const header = (jwt) => JSON.parse(Buffer.from(jwt.split('.')[0], 'base64url'));

async function measure(alg, provider) {
  const realm = `e2e-sizes-${alg.toLowerCase()}`;
  await createRealm(realm, { realmAttrs: { defaultSignatureAlgorithm: alg } });
  if (provider) await addKeyProvider(realm, provider[0], { algorithm: alg, ...(provider[1] ?? {}) });
  const t = await tokenRequest(realm, {
    grant_type: 'password', client_id: 'rp', client_secret: 'rp-test-secret', scope: 'openid', username: TEST_USER.username, password: TEST_USER.password,
  });
  assert.equal(header(t.access_token).alg, alg);
  assert.equal(header(t.id_token).alg, alg);
  const jwk = (await fetchJwks(realm)).keys.find((k) => k.alg === alg);
  const base = `${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect`;
  const userinfo = await fetch(`${base}/userinfo`, { headers: { authorization: `Bearer ${t.access_token}` } });
  const logoutUrl = `${base}/logout?${new URLSearchParams({ id_token_hint: t.id_token, client_id: 'rp' })}`;
  const getLogout = await fetch(logoutUrl, { redirect: 'manual' });
  // a fresh session for the POST variant (the GET may have ended the first one)
  const t2 = await tokenRequest(realm, {
    grant_type: 'password', client_id: 'rp', client_secret: 'rp-test-secret', scope: 'openid', username: TEST_USER.username, password: TEST_USER.password,
  });
  const postLogout = await fetch(`${base}/logout`, {
    method: 'POST', redirect: 'manual', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ id_token_hint: t2.id_token, client_id: 'rp' }),
  });
  return {
    alg, realm,
    accessToken: t.access_token.length, idToken: t.id_token.length, refreshToken: t.refresh_token.length,
    refreshTokenAlg: header(t.refresh_token).alg,
    jwk: JSON.stringify(jwk).length,
    logoutUrl: logoutUrl.length - KEYCLOAK_URL.length,
    userinfo: userinfo.status, getLogout: getLogout.status, postLogout: postLogout.status,
  };
}

describe('artefact sizes and HTTP limits per signature algorithm', () => {
  const results = new Map();
  let browser;

  before(async () => {
    for (const [alg, provider] of CASES) results.set(alg, await measure(alg, provider));
    browser = await launchBrowser();
  });

  after(async () => {
    await browser?.close();
    fs.mkdirSync(REPORTS, { recursive: true });
    const rows = [...results.values()];
    fs.writeFileSync(path.join(REPORTS, 'sizes.json'), JSON.stringify(rows, null, 2));
    const md = ['| Algorithme | Access token | ID token | Refresh token | Entrée JWKS | URL de logout GET | userinfo | logout GET | logout POST |',
      '|---|--:|--:|--:|--:|--:|:-:|:-:|:-:|',
      ...rows.map((r) => `| \`${r.alg}\` | ${r.accessToken} | ${r.idToken} | ${r.refreshToken} | ${r.jwk} | ${r.logoutUrl} | ${r.userinfo} | ${r.getLogout} | ${r.postLogout} |`)];
    fs.writeFileSync(path.join(REPORTS, 'sizes.md'), `${md.join('\n')}\n`);
  });

  test('every token is signed with the realm algorithm; refresh tokens stay HS512 (internal key), whatever the algorithm', () => {
    for (const r of results.values()) assert.equal(r.refreshTokenAlg, 'HS512', r.alg);
    const refresh = [...results.values()].map((r) => r.refreshToken);
    assert.ok(Math.max(...refresh) - Math.min(...refresh) < 64, `refresh tokens ${refresh}`);
  });

  test('ML-DSA and composite tokens fit every Keycloak limit, GET logout included', () => {
    for (const alg of ['RS256', 'ES384', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ML-DSA-87-ES384']) {
      const r = results.get(alg);
      assert.equal(r.userinfo, 200, alg);
      assert.ok([200, 302].includes(r.getLogout), `${alg} GET logout ${r.getLogout}`);
      assert.ok([200, 302].includes(r.postLogout), `${alg} POST logout ${r.postLogout}`);
    }
    const composite = results.get('ML-DSA-87-ES384');
    assert.ok(composite.accessToken > 6000 && composite.accessToken < 8192, `composite access token ${composite.accessToken}`);
    assert.ok(composite.accessToken > 5 * results.get('RS256').accessToken);
  });

  test('SLH-DSA-SHA2-128s tokens (~11 KB) still pass, beyond the 8 KB header line of common proxies', () => {
    const r = results.get('SLH-DSA-SHA2-128s');
    assert.ok(r.accessToken > 8192, `${r.accessToken}`);
    assert.equal(r.userinfo, 200);
    assert.ok([200, 302].includes(r.getLogout));
  });

  test('SLH-DSA-SHA2-256s (~40 KB): the GET logout exceeds the 32779-byte request line (414), POST works', () => {
    const r = results.get('SLH-DSA-SHA2-256s');
    assert.ok(r.logoutUrl > 32779);
    assert.equal(r.getLogout, 414);
    assert.ok([200, 302].includes(r.postLogout));
    assert.equal(r.userinfo, 200, 'a 40 KB Authorization header is under max-header-size');
  });

  test('SLH-DSA-SHAKE-256f (~67 KB): the bearer token exceeds max-header-size (431); POST logout still works', () => {
    const r = results.get('SLH-DSA-SHAKE-256f');
    assert.ok(r.accessToken > 65535);
    assert.equal(r.userinfo, 431);
    assert.ok([200, 302].includes(r.postLogout), 'form attributes up to 128 KB');
  });

  test('browser session cookies do not grow: KEYCLOAK_IDENTITY is signed with the internal HS512 key', async () => {
    const sizes = {};
    for (const alg of ['RS256', 'ML-DSA-87-ES384']) {
      const { realm } = results.get(alg);
      const context = await browser.createBrowserContext();
      try {
        await browserLogin(context, realm);
        const identity = (await context.cookies()).find((c) => c.name === 'KEYCLOAK_IDENTITY' && c.path.includes(realm));
        assert.ok(identity, `${alg} identity cookie`);
        assert.equal(header(identity.value).alg, 'HS512');
        sizes[alg] = identity.value.length;
      } finally {
        await context.close();
      }
    }
    assert.ok(Math.abs(sizes['RS256'] - sizes['ML-DSA-87-ES384']) < 64, JSON.stringify(sizes));
  });
});
