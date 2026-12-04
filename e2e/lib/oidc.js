// Browser-driven OIDC authorization code flow: Puppeteer logs in, a throw-away HTTP server catches the redirect.
import http from 'node:http';
import crypto from 'node:crypto';
import puppeteer from 'puppeteer';
import { KEYCLOAK_URL, TEST_USER } from './config.js';

export const REDIRECT_URI = 'http://localhost:3999/callback';

export async function launchBrowser() {
  return puppeteer.launch({ headless: true, args: ['--no-sandbox'] });
}

/** Listens for the redirect; always closed by the caller, rejects after `timeoutMs`. */
function waitForCallback(timeoutMs = 30000) {
  let server;
  let timer;
  const promise = new Promise((resolve, reject) => {
    server = http.createServer((req, res) => {
      res.end('ok');
      resolve(new URL(req.url, REDIRECT_URI));
    });
    server.on('error', reject);
    server.listen(3999);
    timer = setTimeout(() => reject(new Error(`no redirect to ${REDIRECT_URI} within ${timeoutMs} ms`)), timeoutMs);
  });
  const close = () => { clearTimeout(timer); server.close(); server.closeAllConnections?.(); };
  return { promise, close };
}

/** Runs the login in the browser and returns the callback URL parameters. */
export async function browserLogin(browser, realm, { clientId = 'rp', scope = 'openid', extraParams = {}, user = TEST_USER } = {}) {
  const state = crypto.randomBytes(8).toString('hex');
  const nonce = crypto.randomBytes(8).toString('hex');
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const authUrl = new URL(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/auth`);
  for (const [k, v] of Object.entries({
    client_id: clientId, response_type: 'code', scope, redirect_uri: REDIRECT_URI, state, nonce,
    code_challenge: challenge, code_challenge_method: 'S256', ...extraParams,
  })) authUrl.searchParams.set(k, v);

  const callback = waitForCallback();
  const page = await browser.newPage();
  try {
    await page.goto(authUrl.href);
    await page.waitForSelector('#username', { timeout: 15000 });
    await page.type('#username', user.username);
    await page.type('#password', user.password);
    await page.click('#kc-login');
    const url = await callback.promise.catch(async (e) => {
      const text = await page.evaluate(() => document.body?.innerText ?? '').catch(() => '');
      throw new Error(`${e.message}; login page says: ${text.slice(0, 300)}`);
    });
    if (url.searchParams.get('state') !== state) throw new Error('state mismatch');
    return { code: url.searchParams.get('code'), params: url.searchParams, verifier, nonce };
  } finally {
    callback.close();
    await page.close();
  }
}

export async function tokenRequest(realm, params) {
  const res = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(params),
  });
  const json = await res.json();
  if (!res.ok) throw new Error(`token request failed: ${res.status} ${JSON.stringify(json)}`);
  return json;
}

export async function exchangeCode(realm, login, { clientId = 'rp', clientSecret = 'rp-test-secret', clientAuth } = {}) {
  return tokenRequest(realm, {
    grant_type: 'authorization_code', code: login.code, redirect_uri: REDIRECT_URI, code_verifier: login.verifier,
    client_id: clientId, ...(clientAuth ?? { client_secret: clientSecret }),
  });
}

export async function fetchJwks(realm) {
  const res = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/certs`);
  return res.json();
}

export async function discovery(realm) {
  const res = await fetch(`${KEYCLOAK_URL}/realms/${realm}/.well-known/openid-configuration`);
  return res.json();
}
