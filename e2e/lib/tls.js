// TLS probes shared by the compose (tests/19-tls-hybrid) and Envoy Gateway (k8s/) suites: the negotiated TLS 1.3 group
// is read from `openssl s_client` (OpenSSL >= 3.5, `OPENSSL` for another binary); HTTPS requests trust the test CA.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const CA_FILE = path.join(path.dirname(fileURLToPath(import.meta.url)), '../../deploy/compose/tls/out/ca.pem');
const OPENSSL = process.env.OPENSSL ?? 'openssl';

/** Fails unless the test CA exists and the openssl CLI is >= 3.5 (first release with ML-KEM groups). */
export function assertTlsPrerequisites() {
  assert.ok(fs.existsSync(CA_FILE), 'run `make certs` (or `make up`) first');
  const version = execFileSync(OPENSSL, ['version']).toString();
  const [, major, minor] = version.match(/OpenSSL (\d+)\.(\d+)/) ?? [];
  assert.ok(Number(major) > 3 || (Number(major) === 3 && Number(minor) >= 5), `OpenSSL >= 3.5 required, got ${version}`);
}

/** Runs a TLS 1.3 handshake offering only `groups`; returns the negotiated group, or null when the handshake fails. */
export function negotiatedGroup(port, groups) {
  let out;
  try {
    out = execFileSync(OPENSSL, ['s_client', '-connect', `localhost:${port}`, '-servername', 'localhost', '-CAfile', CA_FILE,
      '-tls1_3', '-groups', groups, '-verify_return_error'], { input: '', stdio: ['pipe', 'pipe', 'pipe'], timeout: 15000 }).toString();
  } catch (e) {
    out = `${e.stdout ?? ''}${e.stderr ?? ''}`;
    if (/alert|handshake failure|errno/i.test(out) && !/Protocol: TLSv1\.3/.test(out)) return null;
  }
  assert.match(out, /Verify return code: 0 \(ok\)/, 'server certificate verified against the test CA');
  // OpenSSL prints "Negotiated TLS1.3 group" for ML-KEM groups ("<NULL>" when no group was agreed) and
  // "Peer Temp Key" for classical ones.
  const hybrid = out.match(/Negotiated TLS1\.3 group: (\S+)/);
  if (hybrid) return hybrid[1] === '<NULL>' ? null : hybrid[1];
  const classical = out.match(/Peer Temp Key: ([^,\s]+)/);
  return classical ? classical[1] : null;
}

/** HTTPS GET trusting the test CA. */
export function get(url, headers = {}) {
  return new Promise((resolve, reject) => {
    https.get(url, { ca: fs.readFileSync(CA_FILE), headers }, (res) => {
      let body = '';
      res.on('data', (c) => { body += c; });
      res.on('end', () => resolve({ status: res.statusCode, body, headers: res.headers }));
    }).on('error', reject);
  });
}
