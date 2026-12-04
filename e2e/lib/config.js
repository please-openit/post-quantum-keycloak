// Endpoints and test-only credentials of the docker compose stack (deploy/compose).
export const KEYCLOAK_URL = process.env.KEYCLOAK_URL ?? 'http://localhost:8080';
export const ADMIN_USER = process.env.KEYCLOAK_ADMIN ?? 'admin';
export const ADMIN_PASSWORD = process.env.KEYCLOAK_ADMIN_PASSWORD ?? 'admin';
export const TEST_USER = { username: 'alice', password: 'alice-test-password', email: 'alice@example.test' };
