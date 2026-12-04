// Baseline: the patched image still runs a classical OIDC login end to end (RS256 realm keys).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createRealm } from '../lib/admin.js';
import { launchBrowser, browserLogin, exchangeCode, fetchJwks } from '../lib/oidc.js';
import { verifyJws } from '../lib/jose.js';

const REALM = 'e2e-smoke';
let browser;

before(async () => {
  await createRealm(REALM);
  browser = await launchBrowser();
});
after(async () => browser?.close());

test('authorization code flow returns RS256 tokens verifiable against the JWKS', async () => {
  const login = await browserLogin(browser, REALM);
  const tokens = await exchangeCode(REALM, login);
  const jwks = await fetchJwks(REALM);
  const id = await verifyJws(tokens.id_token, jwks);
  assert.equal(id.header.alg, 'RS256');
  assert.equal(id.payload.nonce, login.nonce);
  assert.equal(id.payload.preferred_username, 'alice');
  const at = await verifyJws(tokens.access_token, jwks);
  assert.equal(at.payload.iss, `http://localhost:8080/realms/${REALM}`);
});
