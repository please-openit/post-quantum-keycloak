// Migration toolbox: classical and post-quantum keys side by side (algorithm chosen per client), PQ key rotation
// through the active/passive/disabled statuses, and the pqc-signature-algorithm client policy executor.
import { test, before, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRealm, addKeyProvider, api, getClient, updateClient } from '../lib/admin.js';
import { fetchJwks, tokenRequest } from '../lib/oidc.js';
import { verifyJws, decodeJws } from '../lib/jose.js';
import '../lib/pq.js';
import { KEYCLOAK_URL, TEST_USER } from '../lib/config.js';

const PQ = 'ML-DSA-87-ES384';

/** Resource owner password grant: enough to exercise token signing without a browser. */
async function passwordGrant(realm, clientId, clientSecret = 'rp-test-secret') {
  const res = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'password', client_id: clientId, client_secret: clientSecret, scope: 'openid',
      username: TEST_USER.username, password: TEST_USER.password,
    }),
  });
  return { status: res.status, body: await res.json() };
}

async function userinfoStatus(realm, accessToken) {
  const r = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/userinfo`, {
    headers: { authorization: `Bearer ${accessToken}` },
  });
  await r.arrayBuffer();
  return r.status;
}

async function keyComponent(realm, name) {
  const { id } = await api('GET', `/realms/${realm}`);
  const [c] = await api('GET', `/realms/${realm}/components?parent=${id}&type=org.keycloak.keys.KeyProvider&name=${encodeURIComponent(name)}`);
  return c;
}

async function setKeyStatus(realm, name, { active, enabled }) {
  const c = await keyComponent(realm, name);
  if (active !== undefined) c.config.active = [String(active)];
  if (enabled !== undefined) c.config.enabled = [String(enabled)];
  await api('PUT', `/realms/${realm}/components/${c.id}`, c);
}

function pqClient(clientId, alg = PQ) {
  return {
    clientId, protocol: 'openid-connect', publicClient: false, secret: 'rp-test-secret',
    directAccessGrantsEnabled: true, standardFlowEnabled: false,
    attributes: { 'id.token.signed.response.alg': alg, 'access.token.signed.response.alg': alg },
  };
}

describe('dual key: RS256 and composite in the same realm', () => {
  const realm = 'e2e-dual-key';
  let jwks;

  before(async () => {
    await createRealm(realm, { client: { directAccessGrantsEnabled: true } });
    await addKeyProvider(realm, 'composite-generated', { algorithm: PQ });
    await api('POST', `/realms/${realm}/clients`, pqClient('rp-pq'));
    jwks = await fetchJwks(realm);
  });

  test('JWKS publishes the classical and the post-quantum key', () => {
    assert.ok(jwks.keys.some((k) => k.alg === 'RS256' && k.kty === 'RSA'));
    assert.ok(jwks.keys.some((k) => k.alg === PQ && k.kty === 'AKP'));
  });

  test('legacy client keeps RS256, migrated client gets composite tokens', async () => {
    const legacy = await passwordGrant(realm, 'rp');
    assert.equal(legacy.status, 200);
    assert.equal((await verifyJws(legacy.body.id_token, jwks)).header.alg, 'RS256');
    assert.equal((await verifyJws(legacy.body.access_token, jwks)).header.alg, 'RS256');

    const migrated = await passwordGrant(realm, 'rp-pq');
    assert.equal(migrated.status, 200);
    assert.equal((await verifyJws(migrated.body.id_token, jwks)).header.alg, PQ);
    assert.equal((await verifyJws(migrated.body.access_token, jwks)).header.alg, PQ);
  });

  test('Keycloak validates both kinds of access tokens at userinfo', async () => {
    assert.equal(await userinfoStatus(realm, (await passwordGrant(realm, 'rp')).body.access_token), 200);
    assert.equal(await userinfoStatus(realm, (await passwordGrant(realm, 'rp-pq')).body.access_token), 200);
  });

  test('switching the realm default migrates every client without an explicit algorithm', async () => {
    await api('PUT', `/realms/${realm}`, { defaultSignatureAlgorithm: PQ });
    const legacy = await passwordGrant(realm, 'rp');
    assert.equal(decodeJws(legacy.body.id_token).header.alg, PQ);
    await api('PUT', `/realms/${realm}`, { defaultSignatureAlgorithm: 'RS256' });
  });
});

describe('rotation of a post-quantum key (active -> passive -> disabled)', () => {
  const realm = 'e2e-rotation';
  let oldToken, oldKid;

  before(async () => {
    await createRealm(realm, { client: { directAccessGrantsEnabled: true }, realmAttrs: { defaultSignatureAlgorithm: 'ML-DSA-87' } });
    await addKeyProvider(realm, 'ml-dsa-generated', { algorithm: 'ML-DSA-87', priority: '100' }, 'pq-2026');
    const r = await passwordGrant(realm, 'rp');
    oldToken = r.body.access_token;
    oldKid = decodeJws(oldToken).header.kid;
  });

  test('a new key with a higher priority signs new tokens, the old one still validates', async () => {
    await addKeyProvider(realm, 'ml-dsa-generated', { algorithm: 'ML-DSA-87', priority: '200' }, 'pq-2027');
    const fresh = (await passwordGrant(realm, 'rp')).body.access_token;
    const newKid = decodeJws(fresh).header.kid;
    assert.notEqual(newKid, oldKid);
    const jwks = await fetchJwks(realm);
    await verifyJws(fresh, jwks);
    await verifyJws(oldToken, jwks);
    assert.equal(await userinfoStatus(realm, oldToken), 200);
  });

  test('passive: the old key no longer signs but still verifies and stays in the JWKS', async () => {
    await setKeyStatus(realm, 'pq-2027', { active: false });
    await setKeyStatus(realm, 'pq-2026', { active: true });
    // pq-2027 is now passive: even with the higher priority, pq-2026 signs
    const signedBy = decodeJws((await passwordGrant(realm, 'rp')).body.access_token).header.kid;
    assert.equal(signedBy, oldKid);
    await setKeyStatus(realm, 'pq-2027', { active: true });
    await setKeyStatus(realm, 'pq-2026', { active: false });
    assert.notEqual(decodeJws((await passwordGrant(realm, 'rp')).body.access_token).header.kid, oldKid);
    assert.ok((await fetchJwks(realm)).keys.some((k) => k.kid === oldKid));
    assert.equal(await userinfoStatus(realm, oldToken), 200);
  });

  test('disabled: the old key leaves the JWKS and its tokens are refused', async () => {
    await setKeyStatus(realm, 'pq-2026', { enabled: false });
    assert.ok(!(await fetchJwks(realm)).keys.some((k) => k.kid === oldKid));
    assert.equal(await userinfoStatus(realm, oldToken), 401);
  });
});

describe('client policy executor pqc-signature-algorithm', () => {
  const realm = 'e2e-pqc-policy';

  async function setProfile(configuration) {
    await api('PUT', `/realms/${realm}/client-policies/profiles`, {
      profiles: [{ name: 'post-quantum', description: 'PQ signatures only', executors: [{ executor: 'pqc-signature-algorithm', configuration }] }],
    });
  }

  async function createClientStatus(rep) {
    try {
      await api('POST', `/realms/${realm}/clients`, rep);
      return { status: 201 };
    } catch (e) {
      return { status: Number(/-> (\d+)/.exec(e.message)?.[1]), message: e.message };
    }
  }

  before(async () => {
    await createRealm(realm, { client: { directAccessGrantsEnabled: true } });
    await addKeyProvider(realm, 'composite-generated', { algorithm: PQ });
    await addKeyProvider(realm, 'ml-dsa-generated', { algorithm: 'ML-DSA-87' });
    await setProfile({});
    await api('PUT', `/realms/${realm}/client-policies/policies`, {
      policies: [{ name: 'post-quantum', description: 'every client', enabled: true,
        conditions: [{ condition: 'any-client', configuration: {} }], profiles: ['post-quantum'] }],
    });
  });

  test('the executor is listed by the server', async () => {
    const info = await api('GET', '/serverinfo');
    const executors = info.componentTypes['org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider'];
    assert.ok(executors.some((e) => e.id === 'pqc-signature-algorithm'));
  });

  test('a client registered without algorithm gets the level-5 hybrid default', async () => {
    assert.equal((await createClientStatus({ clientId: 'new-app', protocol: 'openid-connect', secret: 'rp-test-secret', directAccessGrantsEnabled: true })).status, 201);
    const c = await getClient(realm, 'new-app');
    for (const a of ['id.token.signed.response.alg', 'access.token.signed.response.alg', 'request.object.signature.alg', 'token.endpoint.auth.signing.alg']) {
      assert.equal(c.attributes[a], PQ, a);
    }
    assert.equal(c.attributes['user.info.response.signature.alg'], undefined);
    const r = await passwordGrant(realm, 'new-app');
    assert.equal(r.status, 200);
    assert.equal(decodeJws(r.body.access_token).header.alg, PQ);
  });

  test('a classical algorithm is refused on registration and update', async () => {
    const created = await createClientStatus(pqClient('rsa-app', 'RS256'));
    assert.equal(created.status, 400);
    assert.match(created.message, /invalid_client_metadata/);
    await assert.rejects(updateClient(realm, 'new-app', { attributes: { 'access.token.signed.response.alg': 'ES256' } }), /400/);
  });

  test('a client created before the policy is blocked at the token endpoint until migrated', async () => {
    const before = await passwordGrant(realm, 'rp');
    assert.equal(before.status, 400);
    assert.equal(before.body.error, 'unauthorized_client');
    assert.match(before.body.error_description, /id\.token\.signed\.response\.alg=RS256/);
    // the authorization endpoint redirects back with the same error
    const auth = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/openid-connect/auth?${new URLSearchParams({
      client_id: 'rp', response_type: 'code', scope: 'openid', redirect_uri: 'http://localhost:3999/callback', state: 's',
    })}`, { redirect: 'manual' });
    assert.equal(auth.status, 302);
    assert.equal(new URL(auth.headers.get('location')).searchParams.get('error'), 'unauthorized_client');
    // an admin update with no algorithm applies the default
    await updateClient(realm, 'rp', {});
    const after = await passwordGrant(realm, 'rp');
    assert.equal(after.status, 200);
    assert.equal(decodeJws(after.body.id_token).header.alg, PQ);
  });

  test('allowed-families narrows the accepted algorithms (hybrid only)', async () => {
    await setProfile({ 'allowed-families': ['COMPOSITE'] });
    const pure = await createClientStatus(pqClient('pure-app', 'ML-DSA-87'));
    assert.equal(pure.status, 400);
    assert.equal((await createClientStatus(pqClient('hybrid-app', 'ML-DSA-65-ES256'))).status, 201);
    await setProfile({});
  });

  test('auto-configure=false keeps the realm default and enforce-on-requests checks it', async () => {
    await setProfile({ 'auto-configure': false });
    assert.equal((await createClientStatus({ clientId: 'bare-app', protocol: 'openid-connect', secret: 'rp-test-secret', directAccessGrantsEnabled: true })).status, 201);
    assert.equal((await getClient(realm, 'bare-app')).attributes['id.token.signed.response.alg'], undefined);
    assert.equal((await passwordGrant(realm, 'bare-app')).status, 400);
    await api('PUT', `/realms/${realm}`, { defaultSignatureAlgorithm: 'ML-DSA-87' });
    const r = await passwordGrant(realm, 'bare-app');
    assert.equal(r.status, 200);
    assert.equal(decodeJws(r.body.id_token).header.alg, 'ML-DSA-87');
    await setProfile({});
  });
});

describe('docs/examples/client-policies-pqc.json', () => {
  const realm = 'e2e-pqc-policy-example';

  test('loads as-is and protects clients carrying the pqc-migrated role', async () => {
    const example = JSON.parse(readFileSync(new URL('../../docs/examples/client-policies-pqc.json', import.meta.url)));
    await createRealm(realm, { client: { directAccessGrantsEnabled: true } });
    await addKeyProvider(realm, 'composite-generated', { algorithm: PQ });
    await api('PUT', `/realms/${realm}/client-policies/profiles`, example.profiles);
    await api('PUT', `/realms/${realm}/client-policies/policies`, example.policies);
    const policies = await api('GET', `/realms/${realm}/client-policies/policies`);
    assert.deepEqual(policies.policies.map((p) => [p.name, p.enabled]),
      [['post-quantum-migrated-clients', true], ['post-quantum-all-clients', false]]);

    // the legacy client has no pqc-migrated role: untouched, still RS256
    assert.equal(decodeJws((await passwordGrant(realm, 'rp')).body.id_token).header.alg, 'RS256');

    // once tagged, the client is under the policy and must be migrated
    const rp = await getClient(realm, 'rp');
    await api('POST', `/realms/${realm}/clients/${rp.id}/roles`, { name: 'pqc-migrated' });
    assert.equal((await passwordGrant(realm, 'rp')).status, 400);
    await updateClient(realm, 'rp', { attributes: { 'id.token.signed.response.alg': PQ, 'access.token.signed.response.alg': PQ } });
    assert.equal(decodeJws((await passwordGrant(realm, 'rp')).body.id_token).header.alg, PQ);
    await assert.rejects(updateClient(realm, 'rp', { attributes: { 'id.token.signed.response.alg': 'RS256' } }), /400/);
  });
});
