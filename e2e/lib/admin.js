// Minimal Keycloak admin REST client used to provision realms, clients, users and key providers per test suite.
import { KEYCLOAK_URL, ADMIN_USER, ADMIN_PASSWORD, TEST_USER } from './config.js';

let cachedToken;

async function adminToken() {
  if (cachedToken && cachedToken.exp > Date.now() + 5000) return cachedToken.value;
  let res;
  // Right after the health check turns green, Keycloak may still answer 503 "Bootstrap in progress".
  for (let attempt = 0; attempt < 60; attempt++) {
    res = await fetch(`${KEYCLOAK_URL}/realms/master/protocol/openid-connect/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'password', client_id: 'admin-cli', username: ADMIN_USER, password: ADMIN_PASSWORD }),
    });
    if (res.status !== 503) break;
    await new Promise((r) => setTimeout(r, 1000));
  }
  if (!res.ok) throw new Error(`admin login failed: ${res.status} ${await res.text()}`);
  const json = await res.json();
  cachedToken = { value: json.access_token, exp: Date.now() + json.expires_in * 1000 };
  return cachedToken.value;
}

export async function api(method, path, body) {
  const res = await fetch(`${KEYCLOAK_URL}/admin${path}`, {
    method,
    headers: { authorization: `Bearer ${await adminToken()}`, ...(body ? { 'content-type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) throw new Error(`${method} ${path} -> ${res.status} ${await res.text()}`);
  const text = await res.text();
  return text ? JSON.parse(text) : undefined;
}

/** Recreates a realm with one confidential client and one user. */
export async function createRealm(realm, { client = {}, realmAttrs = {} } = {}) {
  await api('DELETE', `/realms/${realm}`).catch(() => {});
  await api('POST', '/realms', { realm, enabled: true, ...realmAttrs });
  const clientRep = {
    clientId: 'rp',
    protocol: 'openid-connect',
    publicClient: false,
    secret: 'rp-test-secret',
    standardFlowEnabled: true,
    directAccessGrantsEnabled: true,
    redirectUris: ['http://localhost:3999/*'],
    attributes: {},
    // Keycloak 26.8 only introspects tokens whose audience contains the caller.
    protocolMappers: [{
      name: 'rp-audience', protocol: 'openid-connect', protocolMapper: 'oidc-audience-mapper',
      config: { 'included.client.audience': 'rp', 'access.token.claim': 'true', 'introspection.token.claim': 'true' },
    }],
    ...client,
  };
  await api('POST', `/realms/${realm}/clients`, clientRep);
  await api('POST', `/realms/${realm}/users`, {
    username: TEST_USER.username,
    email: TEST_USER.email,
    firstName: 'Alice',
    lastName: 'Test',
    emailVerified: true,
    enabled: true,
    credentials: [{ type: 'password', value: TEST_USER.password, temporary: false }],
  });
  return clientRep;
}

export async function getClient(realm, clientId) {
  const [c] = await api('GET', `/realms/${realm}/clients?clientId=${encodeURIComponent(clientId)}`);
  return c;
}

export async function updateClient(realm, clientId, patch) {
  const c = await getClient(realm, clientId);
  const merged = { ...c, ...patch, attributes: { ...c.attributes, ...(patch.attributes ?? {}) } };
  await api('PUT', `/realms/${realm}/clients/${c.id}`, merged);
  return merged;
}

/** Adds a key provider component (org.keycloak.keys.KeyProvider) to a realm. */
export async function addKeyProvider(realm, providerId, config = {}, name = providerId) {
  const { id: parentId } = await api('GET', `/realms/${realm}`);
  const cfg = Object.fromEntries(Object.entries({ priority: '200', enabled: 'true', active: 'true', ...config }).map(([k, v]) => [k, [String(v)]]));
  await api('POST', `/realms/${realm}/components`, { name, providerId, providerType: 'org.keycloak.keys.KeyProvider', parentId, config: cfg });
}

export async function updateRealm(realm, patch) {
  await api('PUT', `/realms/${realm}`, patch);
}

export async function serverInfo() {
  return api('GET', '/serverinfo');
}
