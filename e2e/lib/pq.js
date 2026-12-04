// Independent post-quantum JOSE implementation for the tests (@noble/post-quantum): never Keycloak code.
import crypto from 'node:crypto';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { b64u, extraVerifiers } from './jose.js';

export const ML_DSA = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 };

// RFC 9964: AKP key, "pub" = raw public key, pure ML-DSA with an empty context.
for (const [alg, impl] of Object.entries(ML_DSA)) {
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

/** Deterministic test key pair from a 32-byte seed; returns the private AKP JWK as well. */
export function mlDsaKeyPair(alg, seed = crypto.randomBytes(32)) {
  const { publicKey, secretKey } = ML_DSA[alg].keygen(seed);
  const pub = b64u.encode(publicKey);
  const publicJwk = { kty: 'AKP', alg, pub, use: 'sig' };
  publicJwk.kid = akpThumbprint(publicJwk);
  return { alg, secretKey, publicKey, publicJwk, privateJwk: { kty: 'AKP', alg, pub, priv: b64u.encode(seed) } };
}

export function signJws(keyPair, payload, header = {}) {
  const h = b64u.encode(JSON.stringify({ alg: keyPair.alg, kid: keyPair.publicJwk.kid, ...header }));
  const p = b64u.encode(JSON.stringify(payload));
  const sig = ML_DSA[keyPair.alg].sign(Buffer.from(`${h}.${p}`, 'ascii'), keyPair.secretKey);
  return `${h}.${p}.${b64u.encode(sig)}`;
}

/** OIDC at_hash / c_hash: left half of the digest of the ASCII value. */
export function halfHash(value, hash) {
  const d = crypto.createHash(hash.replace('SHA-', 'sha')).update(value, 'ascii').digest();
  return d.subarray(0, d.length / 2).toString('base64url');
}
