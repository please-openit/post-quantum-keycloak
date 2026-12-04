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

/**
 * Composite ML-DSA (draft-ietf-jose-pq-composite-sigs-07 / RFC 10073), written from the specification:
 * M' = Prefix || Label || len(ctx)=0 || PH(M); ML-DSA signs M' with ctx = Label; the classical algorithm signs M';
 * signature = mldsaSig || tradSig (ECDSA in DER); pub = mldsaPk || tradPk.
 */
const PREFIX = Buffer.from('CompositeAlgorithmSignatures2025', 'ascii');
export const COMPOSITE = {
  'ML-DSA-44-ES256': { mldsa: 'ML-DSA-44', label: 'COMPSIG-MLDSA44-ECDSA-P256-SHA256', ph: 'sha256', trad: { crv: 'P-256', hash: 'sha256' } },
  'ML-DSA-65-ES256': { mldsa: 'ML-DSA-65', label: 'COMPSIG-MLDSA65-ECDSA-P256-SHA512', ph: 'sha512', trad: { crv: 'P-256', hash: 'sha256' } },
  'ML-DSA-65-ES384': { mldsa: 'ML-DSA-65', label: 'COMPSIG-MLDSA65-ECDSA-P384-SHA512', ph: 'sha512', trad: { crv: 'P-384', hash: 'sha384' } },
  'ML-DSA-87-ES384': { mldsa: 'ML-DSA-87', label: 'COMPSIG-MLDSA87-ECDSA-P384-SHA512', ph: 'sha512', trad: { crv: 'P-384', hash: 'sha384' } },
  'ML-DSA-44-Ed25519': { mldsa: 'ML-DSA-44', label: 'COMPSIG-MLDSA44-Ed25519-SHA512', ph: 'sha512', trad: { crv: 'Ed25519' } },
};

export function compositeMessage(alg, message) {
  const c = COMPOSITE[alg];
  return Buffer.concat([PREFIX, Buffer.from(c.label, 'ascii'), Buffer.from([0]), crypto.createHash(c.ph).update(message).digest()]);
}

function tradPublicKey(crv, raw) {
  if (crv === 'Ed25519') return crypto.createPublicKey({ key: { kty: 'OKP', crv, x: b64u.encode(raw) }, format: 'jwk' });
  const n = (raw.length - 1) / 2;
  if (raw[0] !== 4) throw new Error('EC point must be uncompressed');
  return crypto.createPublicKey({ key: { kty: 'EC', crv, x: b64u.encode(raw.subarray(1, 1 + n)), y: b64u.encode(raw.subarray(1 + n)) }, format: 'jwk' });
}

export function compositeVerify(alg, pub, message, sig) {
  const c = COMPOSITE[alg];
  const mldsa = ML_DSA[c.mldsa];
  const pkLen = mldsa.lengths.publicKey;
  const sigLen = mldsa.lengths.signature;
  if (sig.length <= sigLen) return false;
  const mPrime = compositeMessage(alg, message);
  const label = Buffer.from(c.label, 'ascii');
  const okPq = mldsa.verify(sig.subarray(0, sigLen), mPrime, pub.subarray(0, pkLen), { context: label });
  const key = tradPublicKey(c.trad.crv, pub.subarray(pkLen));
  const okTrad = c.trad.crv === 'Ed25519'
    ? crypto.verify(null, mPrime, key, sig.subarray(sigLen))
    : crypto.verify(c.trad.hash, mPrime, { key, dsaEncoding: 'der' }, sig.subarray(sigLen));
  return okPq && okTrad;
}

/** Test composite key pair; private material stays in JS objects (never sent to Keycloak in raw form). */
export function compositeKeyPair(alg) {
  const c = COMPOSITE[alg];
  const mldsa = ML_DSA[c.mldsa];
  const seed = crypto.randomBytes(32);
  const pq = mldsa.keygen(seed);
  const trad = c.trad.crv === 'Ed25519'
    ? crypto.generateKeyPairSync('ed25519')
    : crypto.generateKeyPairSync('ec', { namedCurve: c.trad.crv });
  const tradJwk = trad.publicKey.export({ format: 'jwk' });
  const tradPub = c.trad.crv === 'Ed25519'
    ? b64u.decode(tradJwk.x)
    : Buffer.concat([Buffer.from([4]), b64u.decode(tradJwk.x), b64u.decode(tradJwk.y)]);
  const pub = b64u.encode(Buffer.concat([pq.publicKey, tradPub]));
  const publicJwk = { kty: 'AKP', alg, pub, use: 'sig' };
  publicJwk.kid = akpThumbprint(publicJwk);
  const sign = (message) => {
    const mPrime = compositeMessage(alg, message);
    const s1 = mldsa.sign(mPrime, pq.secretKey, { context: Buffer.from(c.label, 'ascii') });
    const s2 = c.trad.crv === 'Ed25519'
      ? crypto.sign(null, mPrime, trad.privateKey)
      : crypto.sign(c.trad.hash, mPrime, { key: trad.privateKey, dsaEncoding: 'der' });
    return Buffer.concat([s1, s2]);
  };
  return { alg, publicJwk, sign };
}

for (const alg of Object.keys(COMPOSITE)) {
  extraVerifiers.set(alg, async (jwk, data, sig) => {
    if (jwk.kty !== 'AKP') throw new Error(`${alg} key must be AKP, got ${jwk.kty}`);
    return compositeVerify(alg, b64u.decode(jwk.pub), data, sig);
  });
}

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
  const input = Buffer.from(`${h}.${p}`, 'ascii');
  const sig = keyPair.sign ? keyPair.sign(input) : PQ_SIGNATURES[keyPair.alg].sign(input, keyPair.secretKey);
  return `${h}.${p}.${b64u.encode(sig)}`;
}

/** OIDC at_hash / c_hash: left half of the digest of the ASCII value. */
export function halfHash(value, hash) {
  const d = crypto.createHash(hash.replace('SHA-', 'sha')).update(value, 'ascii').digest();
  return d.subarray(0, d.length / 2).toString('base64url');
}
