// Independent JWS verification. Keycloak's own code is never used here: classical algorithms go through
// Node's WebCrypto, post-quantum ones through @noble/post-quantum (see lib/pq.js).
import crypto from 'node:crypto';

export const b64u = {
  decode: (s) => Buffer.from(s, 'base64url'),
  encode: (b) => Buffer.from(b).toString('base64url'),
};

export function decodeJws(jws) {
  const parts = jws.split('.');
  if (parts.length !== 3) throw new Error(`not a compact JWS (${parts.length} parts)`);
  const [h, p, s] = parts;
  return {
    header: JSON.parse(b64u.decode(h)),
    payload: JSON.parse(b64u.decode(p)),
    signingInput: Buffer.from(`${h}.${p}`, 'ascii'),
    signature: b64u.decode(s),
  };
}

const classical = {
  RS256: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
  PS256: { name: 'RSA-PSS', hash: 'SHA-256', saltLength: 32 },
  ES256: { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' },
  ES384: { name: 'ECDSA', namedCurve: 'P-384', hash: 'SHA-384' },
};

/** Registry of verifiers for non-WebCrypto algorithms, filled by lib/pq.js. */
export const extraVerifiers = new Map();

export async function verifyJws(jws, jwks) {
  const d = decodeJws(jws);
  const jwk = jwks.keys.find((k) => k.kid === d.header.kid);
  if (!jwk) throw new Error(`kid ${d.header.kid} not in JWKS`);
  if (jwk.alg && jwk.alg !== d.header.alg) throw new Error(`alg mismatch: header ${d.header.alg}, jwk ${jwk.alg}`);
  let ok;
  if (classical[d.header.alg]) {
    const a = classical[d.header.alg];
    const key = await crypto.subtle.importKey('jwk', jwk, a, false, ['verify']);
    ok = await crypto.subtle.verify(a, key, d.signature, d.signingInput);
  } else if (extraVerifiers.has(d.header.alg)) {
    ok = await extraVerifiers.get(d.header.alg)(jwk, d.signingInput, d.signature);
  } else {
    throw new Error(`no independent verifier for ${d.header.alg}`);
  }
  if (!ok) throw new Error(`signature verification failed for ${d.header.alg}`);
  return d;
}
