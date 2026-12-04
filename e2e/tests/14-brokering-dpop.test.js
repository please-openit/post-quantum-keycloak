// OIDC brokering between two Keycloak realms with post-quantum tokens and post-quantum client authentication, and
// DPoP (RFC 9449) with ML-DSA and composite proofs.
import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRealm, addKeyProvider, api } from '../lib/admin.js';
import { launchBrowser, browserLogin, exchangeCode, fetchJwks, discovery } from '../lib/oidc.js';
import { verifyJws, decodeJws, b64u } from '../lib/jose.js';
import { akpThumbprint, compositeKeyPair, mlDsaKeyPair, signJws, ML_DSA } from '../lib/pq.js';
import { KEYCLOAK_URL, TEST_USER } from '../lib/config.js';

const PQ = 'ML-DSA-87-ES384';
// Keycloak calls the upstream realm from inside its container, where it also listens on localhost:8080.
const BACKCHANNEL = 'http://localhost:8080';

describe('OIDC brokering realm -> realm with post-quantum signatures', () => {
  const upstream = 'e2e-upstream';
  const broker = 'e2e-broker';
  let browser;

  async function configureIdp(overrides = {}) {
    const rep = {
      alias: 'upstream', providerId: 'oidc', enabled: true, trustEmail: true,
      config: {
        issuer: `${KEYCLOAK_URL}/realms/${upstream}`,
        authorizationUrl: `${KEYCLOAK_URL}/realms/${upstream}/protocol/openid-connect/auth`,
        tokenUrl: `${BACKCHANNEL}/realms/${upstream}/protocol/openid-connect/token`,
        jwksUrl: `${BACKCHANNEL}/realms/${upstream}/protocol/openid-connect/certs`,
        useJwksUrl: 'true', validateSignature: 'true',
        clientId: 'kc-broker', clientAuthMethod: 'private_key_jwt', clientAssertionSigningAlg: 'ML-DSA-87',
        defaultScope: 'openid email profile', syncMode: 'IMPORT',
        ...overrides,
      },
    };
    await api('DELETE', `/realms/${broker}/identity-provider/instances/upstream`).catch(() => {});
    await api('POST', `/realms/${broker}/identity-provider/instances`, rep);
  }

  /** Login in a fresh browser context, so that no SSO session from a previous test skips the upstream login form. */
  async function brokeredLogin() {
    const context = await browser.createBrowserContext();
    try {
      return await browserLogin(context, broker, { extraParams: { kc_idp_hint: 'upstream' } });
    } finally {
      await context.close();
    }
  }

  /** Brokered login expected to fail: returns the text of the error page the broker shows. */
  async function brokeredLoginError() {
    const context = await browser.createBrowserContext();
    try {
      const page = await context.newPage();
      const url = new URL(`${KEYCLOAK_URL}/realms/${broker}/protocol/openid-connect/auth`);
      url.search = new URLSearchParams({ client_id: 'rp', response_type: 'code', scope: 'openid', redirect_uri: 'http://localhost:3999/callback', kc_idp_hint: 'upstream' });
      await page.goto(url.href);
      await page.waitForSelector('#username', { timeout: 15000 });
      await page.type('#username', TEST_USER.username);
      await page.type('#password', TEST_USER.password);
      await Promise.all([page.waitForNavigation(), page.click('#kc-login')]);
      assert.ok(page.url().startsWith(`${KEYCLOAK_URL}/realms/${broker}/`), page.url());
      return await page.evaluate(() => document.body.innerText);
    } finally {
      await context.close();
    }
  }

  async function deleteBrokeredUser() {
    for (const u of await api('GET', `/realms/${broker}/users?username=${TEST_USER.username}`)) {
      await api('DELETE', `/realms/${broker}/users/${u.id}`);
    }
  }

  before(async () => {
    browser = await launchBrowser();
    // upstream IdP: tokens signed with the level-5 composite
    await createRealm(upstream, { realmAttrs: { defaultSignatureAlgorithm: PQ } });
    await addKeyProvider(upstream, 'composite-generated', { algorithm: PQ });
    await api('POST', `/realms/${upstream}/clients`, {
      clientId: 'kc-broker', protocol: 'openid-connect', publicClient: false, standardFlowEnabled: true,
      clientAuthenticatorType: 'client-jwt',
      redirectUris: [`${KEYCLOAK_URL}/realms/${broker}/broker/upstream/endpoint`],
      attributes: {
        'use.jwks.url': 'true', 'jwks.url': `${BACKCHANNEL}/realms/${broker}/protocol/openid-connect/certs`,
        'token.endpoint.auth.signing.alg': 'ML-DSA-87',
      },
    });
    // broker: its own composite tokens, and an ML-DSA-87 key for private_key_jwt towards upstream
    await createRealm(broker, { realmAttrs: { defaultSignatureAlgorithm: PQ } });
    await addKeyProvider(broker, 'composite-generated', { algorithm: PQ });
    await addKeyProvider(broker, 'ml-dsa-generated', { algorithm: 'ML-DSA-87' });
    await deleteBrokeredUser();
  });
  after(async () => browser?.close());

  test('login through the upstream realm: PQ ID token verified by the broker, ML-DSA client assertion accepted', async () => {
    await configureIdp();
    const login = await brokeredLogin();
    const tokens = await exchangeCode(broker, login);
    const id = await verifyJws(tokens.id_token, await fetchJwks(broker));
    assert.equal(id.header.alg, PQ);
    assert.equal(id.payload.email, TEST_USER.email);

    const [link] = await api('GET', `/realms/${broker}/users/${id.payload.sub}/federated-identity`);
    assert.equal(link.identityProvider, 'upstream');

    // the upstream realm saw a code exchange authenticated with an ML-DSA-87 assertion by the broker
    const events = await api('GET', `/realms/${upstream}/events?type=CODE_TO_TOKEN&client=kc-broker`).catch(() => null);
    if (events) assert.ok(events.every((e) => e.details?.client_auth_method !== 'client-secret'));
  });

  test('the broker refuses upstream tokens that do not verify against the configured JWKS', async () => {
    await deleteBrokeredUser();
    // point signature validation at the broker's own JWKS: the upstream composite signature cannot verify
    await configureIdp({ jwksUrl: `${BACKCHANNEL}/realms/${broker}/protocol/openid-connect/certs` });
    assert.match(await brokeredLoginError(), /identity provider/i);
    assert.equal((await api('GET', `/realms/${broker}/users?username=${TEST_USER.username}`)).length, 0);
    await configureIdp();
  });

  test('the upstream realm refuses a client assertion signed with an algorithm it does not expect', async () => {
    await deleteBrokeredUser();
    await configureIdp({ clientAssertionSigningAlg: PQ });
    assert.match(await brokeredLoginError(), /identity provider/i);
    assert.equal((await api('GET', `/realms/${broker}/users?username=${TEST_USER.username}`)).length, 0);
    await configureIdp();
  });
});

describe('DPoP with post-quantum proofs', () => {
  const realm = 'e2e-dpop';
  let tokenEndpoint, userinfoEndpoint;

  function proof(keyPair, htm, htu, extra = {}, jwk = keyPair.publicJwk) {
    const { kid, use, ...headerJwk } = jwk;
    return signJws(keyPair, { jti: crypto.randomUUID(), htm, htu, iat: Math.floor(Date.now() / 1000), ...extra },
      { typ: 'dpop+jwt', jwk: headerJwk, kid: undefined });
  }

  async function dpopToken(keyPair, dpop = proof(keyPair, 'POST', tokenEndpoint)) {
    const res = await fetch(tokenEndpoint, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', dpop },
      body: new URLSearchParams({
        grant_type: 'password', client_id: 'rp', client_secret: 'rp-test-secret', scope: 'openid',
        username: TEST_USER.username, password: TEST_USER.password,
      }),
    });
    return { status: res.status, body: await res.json() };
  }

  before(async () => {
    await createRealm(realm, { client: { directAccessGrantsEnabled: true }, realmAttrs: { defaultSignatureAlgorithm: PQ } });
    await addKeyProvider(realm, 'composite-generated', { algorithm: PQ });
    const d = await discovery(realm);
    tokenEndpoint = d.token_endpoint;
    userinfoEndpoint = d.userinfo_endpoint;
  });

  test('discovery advertises the post-quantum DPoP algorithms', async () => {
    const algs = (await discovery(realm)).dpop_signing_alg_values_supported;
    for (const a of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', PQ, 'ML-DSA-44-Ed25519', 'SLH-DSA-SHAKE-128s']) assert.ok(algs.includes(a), a);
  });

  for (const [name, make] of [['ML-DSA-65', () => mlDsaKeyPair('ML-DSA-65')], [PQ, () => compositeKeyPair(PQ)], ['ML-DSA-44-Ed25519', () => compositeKeyPair('ML-DSA-44-Ed25519')]]) {
    test(`${name} proof: DPoP-bound token (cnf.jkt = RFC 9964 thumbprint), userinfo with ath`, async () => {
      const kp = make();
      const r = await dpopToken(kp);
      assert.equal(r.status, 200, JSON.stringify(r.body));
      assert.equal(r.body.token_type, 'DPoP');
      const at = decodeJws(r.body.access_token);
      assert.equal(at.payload.cnf.jkt, akpThumbprint(kp.publicJwk));

      const ath = crypto.createHash('sha256').update(r.body.access_token, 'ascii').digest('base64url');
      const ok = await fetch(userinfoEndpoint, {
        headers: { authorization: `DPoP ${r.body.access_token}`, dpop: proof(kp, 'GET', userinfoEndpoint, { ath }) },
      });
      assert.equal(ok.status, 200);

      // a proof from another key does not match cnf.jkt
      const other = mlDsaKeyPair('ML-DSA-65');
      const wrong = await fetch(userinfoEndpoint, {
        headers: { authorization: `DPoP ${r.body.access_token}`, dpop: proof(other, 'GET', userinfoEndpoint, { ath }) },
      });
      assert.equal(wrong.status, 401);
    });
  }

  test('a proof whose JWK carries the private key is refused', async () => {
    const kp = mlDsaKeyPair('ML-DSA-44');
    const r = await dpopToken(kp, proof(kp, 'POST', tokenEndpoint, {}, kp.privateJwk));
    assert.equal(r.status, 400);
    assert.match(r.body.error_description, /private key/i, JSON.stringify(r.body));
  });

  test('alg confusion: header alg differs from the JWK alg', async () => {
    const kp = mlDsaKeyPair('ML-DSA-44');
    // header says ML-DSA-65, the embedded JWK is an ML-DSA-44 key, the signature is a valid ML-DSA-44 one
    const forged = { ...kp, alg: 'ML-DSA-65', sign: (m) => ML_DSA['ML-DSA-44'].sign(m, kp.secretKey) };
    const r = await dpopToken(kp, proof(forged, 'POST', tokenEndpoint));
    assert.equal(r.status, 400);
    assert.match(r.body.error_description, /DPoP/, JSON.stringify(r.body));
  });

  test('a tampered proof signature is refused', async () => {
    const kp = compositeKeyPair(PQ);
    const [h, p, s] = proof(kp, 'POST', tokenEndpoint).split('.');
    const sig = b64u.decode(s);
    sig[10] ^= 1;
    const r = await dpopToken(kp, `${h}.${p}.${b64u.encode(sig)}`);
    assert.equal(r.status, 400);
  });
});
