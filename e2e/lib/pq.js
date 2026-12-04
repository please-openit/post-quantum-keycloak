// Independent post-quantum JOSE implementation for the tests (@noble/post-quantum): never Keycloak code.
import crypto from 'node:crypto';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import * as slh from '@noble/post-quantum/slh-dsa.js';
import { b64u, extraVerifiers } from './jose.js';

export const ML_DSA = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };
// draft-ietf-cose-sphincs-plus (128s) and the project's experimental category-5 identifiers.
export const SLH_DSA = {
  'SLH-DSA-SHA2-128s': slh.slh_dsa_sha2_128s,
  'SLH-DSA-SHAKE-128s': slh.slh_dsa_shake_128s,
  'SLH-DSA-SHA2-256s': slh.slh_dsa_sha2_256s,
  'SLH-DSA-SHAKE-256s': slh.slh_dsa_shake_256s,
  'SLH-DSA-SHAKE-256f': slh.slh_dsa_shake_256f,
};
export const PQ_SIGNATURES = { ...ML_DSA, ...SLH_DSA };

// AKP keys, "pub" = raw public key, pure ML-DSA / SLH-DSA with an empty context.
for (const [alg, impl] of Object.entries(PQ_SIGNATURES)) {
  extraVerifiers.set(alg, async (jwk, data, sig) => {
    if (jwk.kty !== 'AKP') throw new Error(`${alg} key must be AKP, got ${jwk.kty}`);
    return impl.verify(sig, data, b64u.decode(jwk.pub));
  });
}

/** RFC 7638 thumbprint with the RFC 9964 required members, in lexicographic order. */
export function akpThumbprint(jwk) {
  const canonical = JSON.stringify({ alg: jwk.alg, kty: 'AKP', pub: jwk.pub });
  return crypto.createHash('sha256').update(canonical).digest('base64url');
}

/**
 * Test key pair with its private AKP JWK. ML-DSA: "priv" is the 32-byte seed. SLH-DSA: "priv" is the 4n-byte
 * secret key (noble derives it from 3n bytes of seed material).
 */
export function pqKeyPair(alg, seed) {
  const impl = PQ_SIGNATURES[alg];
  const { publicKey, secretKey } = impl.keygen(seed ?? crypto.randomBytes(impl.lengths.seed));
  const pub = b64u.encode(publicKey);
  const publicJwk = { kty: 'AKP', alg, pub, use: 'sig' };
  publicJwk.kid = akpThumbprint(publicJwk);
  const priv = ML_DSA[alg] ? (seed ?? null) : secretKey;
  return { alg, secretKey, publicKey, publicJwk, privateJwk: { kty: 'AKP', alg, pub, ...(priv ? { priv: b64u.encode(priv) } : {}) } };
}

export function mlDsaKeyPair(alg, seed = crypto.randomBytes(32)) {
  return pqKeyPair(alg, seed);
}

export function signJws(keyPair, payload, header = {}) {
  const h = b64u.encode(JSON.stringify({ alg: keyPair.alg, kid: keyPair.publicJwk.kid, ...header }));
  const p = b64u.encode(JSON.stringify(payload));
  const sig = PQ_SIGNATURES[keyPair.alg].sign(Buffer.from(`${h}.${p}`, 'ascii'), keyPair.secretKey);
  return `${h}.${p}.${b64u.encode(sig)}`;
}

/** OIDC at_hash / c_hash: left half of the digest of the ASCII value. */
export function halfHash(value, hash) {
  const d = crypto.createHash(hash.replace('SHA-', 'sha')).update(value, 'ascii').digest();
  return d.subarray(0, d.length / 2).toString('base64url');
}
