// Post-quantum passkeys (pqc-webauthn): registration required action and authenticator with ML-DSA credentials,
// driven through the real login pages by Puppeteer with a software ML-DSA authenticator (lib/webauthn.js).
import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRealm, api } from '../lib/admin.js';
import { launchBrowser, tokenRequest, REDIRECT_URI } from '../lib/oidc.js';
import { SoftAuthenticator, installAuthenticator, cbor } from '../lib/webauthn.js';
import { KEYCLOAK_URL, TEST_USER } from '../lib/config.js';

const realm = 'e2e-webauthn-pqc';

describe('post-quantum passkeys (ML-DSA WebAuthn)', () => {
  let browser;
  let userId;

  async function credentials() {
    return (await api('GET', `/realms/${realm}/users/${userId}/credentials`)).filter((c) => c.type === 'webauthn-pqc');
  }

  async function deleteCredentials() {
    for (const c of await credentials()) await api('DELETE', `/realms/${realm}/users/${userId}/credentials/${c.id}`);
  }

  /**
   * Password + passkey login in a fresh context. `step` is the passkey page expected after the password:
   * 'register' (required action) or 'authenticate'. Returns { code } or, with expectError, { errorText }.
   */
  async function login(authenticator, { step = 'authenticate', expectError = false } = {}) {
    const context = await browser.createBrowserContext();
    const page = await context.newPage();
    try {
      await installAuthenticator(page, authenticator);
      let resolveCallback;
      const callback = new Promise((r) => { resolveCallback = r; });
      await page.setRequestInterception(true);
      page.on('request', (req) => {
        if (req.url().startsWith(REDIRECT_URI)) {
          resolveCallback(new URL(req.url()));
          req.respond({ status: 200, contentType: 'text/plain', body: 'ok' }).catch(() => {});
        } else {
          req.continue().catch(() => {});
        }
      });
      const auth = new URL(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/auth`);
      auth.search = new URLSearchParams({ client_id: 'rp', response_type: 'code', scope: 'openid', redirect_uri: REDIRECT_URI, state: 'st' });
      await page.goto(auth.href);
      await page.waitForSelector('#username', { timeout: 15000 });
      await page.type('#username', TEST_USER.username);
      await page.type('#password', TEST_USER.password);
      await Promise.all([page.waitForNavigation(), page.click('#kc-login')]);
      const button = `#pqc-webauthn-${step}`;
      await page.waitForSelector(button, { timeout: 10000 });
      if (expectError) {
        await Promise.all([page.waitForNavigation(), page.click(button)]);
        await page.waitForSelector(button, { timeout: 10000 }); // the same page again, with an error
        return { errorText: await page.evaluate(() => document.body.innerText) };
      }
      await page.click(button);
      const url = await Promise.race([callback, new Promise((_, rej) => setTimeout(() => rej(new Error('no redirect to the client')), 15000))]);
      return { code: url.searchParams.get('code') };
    } finally {
      await page.setRequestInterception(false).catch(() => {});
      await page.goto('about:blank').catch(() => {});
      await context.close();
    }
  }

  async function exchange(code) {
    return tokenRequest(realm, { grant_type: 'authorization_code', code, redirect_uri: REDIRECT_URI, client_id: 'rp', client_secret: 'rp-test-secret' });
  }

  before(async () => {
    browser = await launchBrowser();
    await createRealm(realm);
    [{ id: userId }] = await api('GET', `/realms/${realm}/users?username=${TEST_USER.username}&exact=true`);
    await api('POST', `/realms/${realm}/authentication/register-required-action`, { providerId: 'pqc-webauthn-register', name: 'Post-quantum passkey' });
    // browser flow: username + password, then the post-quantum passkey (required)
    await api('POST', `/realms/${realm}/authentication/flows`, { alias: 'pqc-passkey', providerId: 'basic-flow', topLevel: true, builtIn: false });
    for (const provider of ['auth-username-password-form', 'pqc-webauthn-authenticator']) {
      await api('POST', `/realms/${realm}/authentication/flows/pqc-passkey/executions/execution`, { provider });
    }
    for (const e of await api('GET', `/realms/${realm}/authentication/flows/pqc-passkey/executions`)) {
      await api('PUT', `/realms/${realm}/authentication/flows/pqc-passkey/executions`, { ...e, requirement: 'REQUIRED' });
    }
    await api('PUT', `/realms/${realm}`, { browserFlow: 'pqc-passkey' });
  });
  after(async () => browser?.close());

  test('the providers are registered (server info)', async () => {
    const info = await api('GET', '/serverinfo');
    assert.ok(info.providers.authenticator.providers['pqc-webauthn-authenticator']);
    assert.ok(info.providers['required-action'].providers['pqc-webauthn-register']);
    assert.ok(info.providers.credential.providers['pqc-webauthn']);
  });

  for (const alg of ['ML-DSA-65', 'ML-DSA-87', 'ML-DSA-44']) {
    test(`${alg}: first login registers the passkey (packed self-attestation), next logins verify it`, async () => {
      await deleteCredentials();
      const authenticator = new SoftAuthenticator({ alg });
      const first = await login(authenticator, { step: 'register' });
      assert.ok((await exchange(first.code)).access_token);

      const [create] = authenticator.calls;
      assert.deepEqual(create.options.pubKeyCredParams.map((p) => p.alg), [-50, -49, -48], 'ML-DSA-87 first');
      assert.equal(create.options.rp.id, 'localhost');
      const [stored] = await credentials();
      const data = JSON.parse(stored.credentialData);
      assert.equal(data.algorithm, { 'ML-DSA-44': -48, 'ML-DSA-65': -49, 'ML-DSA-87': -50 }[alg]);
      assert.equal(data.format, 'packed');
      assert.equal(Buffer.from(data.publicKey, 'base64url').length, { 'ML-DSA-44': 1312, 'ML-DSA-65': 1952, 'ML-DSA-87': 2592 }[alg]);
      assert.equal(stored.secretData, undefined, 'no secret data exposed');

      for (let i = 1; i <= 2; i++) {
        const next = await login(authenticator);
        assert.ok((await exchange(next.code)).access_token);
        const [after] = await credentials();
        assert.equal(JSON.parse(after.credentialData).signCount, i, 'signature counter stored');
      }
    });
  }

  describe('assertions that must be refused', () => {
    let authenticator;
    before(async () => {
      await deleteCredentials();
      authenticator = new SoftAuthenticator({ alg: 'ML-DSA-65', fmt: 'none' });
      await login(authenticator, { step: 'register' });
    });

    for (const [name, tamper, setup] of [
      ['signature by another key', { signWithOtherKey: true }],
      ['foreign origin', { origin: 'http://evil.localhost:8080' }],
      ['other RP ID', { rpId: 'example.com' }],
      ['replayed challenge', { challenge: crypto.randomBytes(32).toString('base64url') }],
      ['registration response type', { type: 'webauthn.create' }],
      // a successful login first stores a non-zero counter; the clone then presents the same value again
      ['signature counter that does not increase (cloned authenticator)', {}, async (a) => { await login(authenticator); a.counterStep = 0; }],
      ['user not present (UP flag cleared)', {}, (a) => { a.flags = 0x04; }],
    ]) {
      test(name, async () => {
        const a = Object.assign(Object.create(Object.getPrototypeOf(authenticator)), authenticator, { tamper, counterStep: 1, flags: 0x05 });
        await setup?.(a);
        const { errorText } = await login(a, { expectError: true });
        assert.match(errorText, /could not be verified/);
      });
    }

    test('an authenticator without the credential (NotAllowedError) is refused', async () => {
      const { errorText } = await login(new SoftAuthenticator(), { expectError: true });
      assert.match(errorText, /could not be verified/);
    });

    test('the legitimate authenticator still works after the refusals', async () => {
      const { code } = await login(authenticator);
      assert.ok(code);
    });
  });

  test('registration with a forged packed self-attestation is refused and nothing is stored', async () => {
    await deleteCredentials();
    const a = new SoftAuthenticator({ alg: 'ML-DSA-87' });
    a.tamper = { signWithOtherKey: true };
    const { errorText } = await login(a, { step: 'register', expectError: true });
    assert.match(errorText, /could not be registered/);
    assert.equal((await credentials()).length, 0);
  });

  test('CBOR encoder sanity (definite lengths, negative keys)', () => {
    assert.equal(cbor(new Map([[1, 7], [-1, Buffer.from([1])]])).toString('hex'), 'a201072041' + '01');
  });
});
