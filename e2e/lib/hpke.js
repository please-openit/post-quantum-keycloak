// Independent HPKE (draft-ietf-hpke-hpke-06 one-stage key schedule, draft-ietf-hpke-pq-05 KEMs) and JWE HPKE
// (draft-ietf-jose-hpke-encrypt-22, draft-ietf-jose-hpke-pq-pqt-02) used to check what Keycloak produces.
// KEMs come from @noble/post-quantum, SHAKE from @noble/hashes, AES-GCM from node:crypto.
import crypto from 'node:crypto';
import { ml_kem768, ml_kem1024 } from '@noble/post-quantum/ml-kem.js';
import { ml_kem768_p256, ml_kem1024_p384, ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { shake128, shake256 } from '@noble/hashes/sha3.js';
import { b64u } from './jose.js';
import { frodoKem } from './frodo.js';

const enc = new TextEncoder();
const u16 = (n) => Uint8Array.of((n >> 8) & 0xff, n & 0xff);
const cat = (...parts) => Buffer.concat(parts.map((p) => Buffer.from(p)));
const lp = (x) => cat(u16(x.length), x);

/** kem_id -> noble KEM, private key (seed) length. */
export const KEMS = {
  0x0041: { name: 'ML-KEM-768', kem: ml_kem768, nsk: 64 },
  0x0042: { name: 'ML-KEM-1024', kem: ml_kem1024, nsk: 64 },
  0x0050: { name: 'MLKEM768-P256', kem: ml_kem768_p256, nsk: 32 },
  0x0051: { name: 'MLKEM1024-P384', kem: ml_kem1024_p384, nsk: 32 },
  0x647a: { name: 'MLKEM768-X25519', kem: ml_kem768_x25519, nsk: 32 },
  // experimental private kem_ids (ADR 0012); the KEM runs on BouncyCastle through lib/frodo.js
  0xff00: { name: 'FrodoKEM-976-AES', kem: frodoKem('976-AES'), nsk: 32 },
  0xff01: { name: 'FrodoKEM-976-SHAKE', kem: frodoKem('976-SHAKE'), nsk: 32 },
  0xff02: { name: 'FrodoKEM-1344-AES', kem: frodoKem('1344-AES'), nsk: 32 },
  0xff03: { name: 'FrodoKEM-1344-SHAKE', kem: frodoKem('1344-SHAKE'), nsk: 32 },
};
export const KDFS = {
  0x0010: { xof: shake128, nh: 32 },
  0x0011: { xof: shake256, nh: 64 },
};
export const AEADS = {
  0x0001: { name: 'aes-128-gcm', nk: 16 },
  0x0002: { name: 'aes-256-gcm', nk: 32 },
};

/** JOSE alg -> HPKE suite (draft-ietf-jose-hpke-pq-pqt-02). */
export const JOSE_HPKE = {
  'HPKE-8': [0x0050, 0x0011, 0x0002], 'HPKE-9': [0x647a, 0x0011, 0x0002], 'HPKE-10': [0x0051, 0x0011, 0x0002],
  'HPKE-12': [0x0041, 0x0011, 0x0002], 'HPKE-13': [0x0042, 0x0011, 0x0002],
};
for (const k of Object.keys(JOSE_HPKE)) JOSE_HPKE[`${k}-KE`] = JOSE_HPKE[k];
// experimental, Key Encryption only (ADR 0012)
Object.assign(JOSE_HPKE, {
  'HPKE-X-FRODO976-AES-KE': [0xff00, 0x0011, 0x0002], 'HPKE-X-FRODO976-SHAKE-KE': [0xff01, 0x0011, 0x0002],
  'HPKE-X-FRODO1344-AES-KE': [0xff02, 0x0011, 0x0002], 'HPKE-X-FRODO1344-SHAKE-KE': [0xff03, 0x0011, 0x0002],
});

function labeledDerive(xof, suiteId, ikm, label, context, L) {
  const labeled = cat(ikm, enc.encode('HPKE-v1'), suiteId, lp(enc.encode(label)), u16(L), context);
  return Buffer.from(xof(labeled, { dkLen: L }));
}

/** DeriveKeyPair(ikm): the private key is the KEM seed, re-expanded on use. */
export function deriveKeyPair(kemId, ikm) {
  const { kem, nsk } = KEMS[kemId];
  const seed = labeledDerive(shake256, cat(enc.encode('KEM'), u16(kemId)), ikm, 'DeriveKeyPair', new Uint8Array(0), nsk);
  return { sk: seed, pk: Buffer.from(kem.keygen(seed).publicKey) };
}

export function publicKeyFromSeed(kemId, seed) {
  return Buffer.from(KEMS[kemId].kem.keygen(Buffer.from(seed)).publicKey);
}

/** One-stage key schedule (base or psk mode). */
export function keySchedule([kemId, kdfId, aeadId], sharedSecret, info, { psk = new Uint8Array(0), pskId = new Uint8Array(0) } = {}) {
  const { xof, nh } = KDFS[kdfId];
  const nk = AEADS[aeadId].nk;
  const nn = 12;
  const suiteId = cat(enc.encode('HPKE'), u16(kemId), u16(kdfId), u16(aeadId));
  const mode = psk.length ? 1 : 0;
  const secrets = cat(lp(psk), lp(sharedSecret));
  const context = cat([mode], lp(pskId), lp(info));
  const secret = labeledDerive(xof, suiteId, secrets, 'secret', context, nk + nn + nh);
  return { key: secret.subarray(0, nk), baseNonce: secret.subarray(nk, nk + nn), exporterSecret: secret.subarray(nk + nn), aead: AEADS[aeadId].name, suiteId, xof };
}

function aeadSeal(ctx, aad, pt, seq = 0) {
  const nonce = Buffer.from(ctx.baseNonce);
  nonce.writeUInt32BE((nonce.readUInt32BE(8) ^ seq) >>> 0, 8);
  const c = crypto.createCipheriv(ctx.aead, ctx.key, nonce);
  c.setAAD(aad);
  return cat(c.update(pt), c.final(), c.getAuthTag());
}

function aeadOpen(ctx, aad, ct, seq = 0) {
  const nonce = Buffer.from(ctx.baseNonce);
  nonce.writeUInt32BE((nonce.readUInt32BE(8) ^ seq) >>> 0, 8);
  const d = crypto.createDecipheriv(ctx.aead, ctx.key, nonce);
  d.setAAD(aad);
  d.setAuthTag(ct.subarray(ct.length - 16));
  return cat(d.update(ct.subarray(0, ct.length - 16)), d.final());
}

export function exportSecret(ctx, exporterContext, L) {
  return labeledDerive(ctx.xof, ctx.suiteId, ctx.exporterSecret, 'sec', exporterContext, L);
}

export function decap(kemId, encapsulated, sk) {
  const { kem } = KEMS[kemId];
  const { secretKey } = kem.keygen(Buffer.from(sk));
  return Buffer.from(kem.decapsulate(encapsulated, secretKey));
}

export function seal(suite, pkR, info, aad, pt) {
  const { cipherText, sharedSecret } = KEMS[suite[0]].kem.encapsulate(pkR);
  const ctx = keySchedule(suite, sharedSecret, info);
  return { enc: Buffer.from(cipherText), ct: aeadSeal(ctx, aad, pt) };
}

export function open(suite, encapsulated, skR, info, aad, ct) {
  return aeadOpen(keySchedule(suite, decap(suite[0], encapsulated, skR), info), aad, ct);
}

export { aeadOpen as _aeadOpen, aeadSeal as _aeadSeal };

/** Recipient_structure (draft-ietf-jose-hpke-encrypt-22, Section 6.1). */
export function recipientStructure(contentEncryptionAlg, extraInfo = new Uint8Array(0)) {
  return cat(enc.encode('JOSE-HPKE rcpt'), [0xff], enc.encode(contentEncryptionAlg), [0xff], extraInfo);
}

const CONTENT_ALGS = { A128GCM: 'aes-128-gcm', A192GCM: 'aes-192-gcm', A256GCM: 'aes-256-gcm' };

/** Decrypts a compact JWE using an HPKE alg (integrated or -KE) with the private AKP JWK. */
export function decryptJwe(compact, privateJwk) {
  const [h, ek, iv, ct, tag] = compact.split('.');
  const header = JSON.parse(b64u.decode(h).toString('utf8'));
  const suite = JOSE_HPKE[header.alg];
  if (!suite) throw new Error(`not an HPKE alg: ${header.alg}`);
  if (privateJwk.alg !== header.alg) throw new Error(`key alg ${privateJwk.alg} does not match ${header.alg}`);
  const sk = b64u.decode(privateJwk.priv);
  const aad = Buffer.from(h, 'ascii');
  if (header.alg.endsWith('-KE')) {
    if (!header.ek || !header.enc) throw new Error('KE mode requires "ek" and "enc"');
    const cek = open(suite, b64u.decode(header.ek), sk, recipientStructure(header.enc), new Uint8Array(0), b64u.decode(ek));
    const d = crypto.createDecipheriv(CONTENT_ALGS[header.enc], cek, b64u.decode(iv));
    d.setAAD(aad);
    d.setAuthTag(b64u.decode(tag));
    return { header, plaintext: cat(d.update(b64u.decode(ct)), d.final()) };
  }
  if (header.enc || header.ek || iv || tag) throw new Error('integrated mode: no "enc", no "ek", empty IV and tag');
  return { header, plaintext: open(suite, b64u.decode(ek), sk, new Uint8Array(0), aad, b64u.decode(ct)) };
}

/** Encrypts to a public AKP JWK (KE mode, as Keycloak does for request objects). */
export function encryptJwe(plaintext, publicJwk, { enc: contentAlg = 'A256GCM', cty, kid = publicJwk.kid } = {}) {
  const suite = JOSE_HPKE[publicJwk.alg];
  if (!publicJwk.alg.endsWith('-KE')) throw new Error('only -KE algorithms');
  const cek = crypto.randomBytes({ A128GCM: 16, A192GCM: 24, A256GCM: 32 }[contentAlg]);
  const { enc: encapsulated, ct: encryptedKey } = seal(suite, b64u.decode(publicJwk.pub), recipientStructure(contentAlg), new Uint8Array(0), cek);
  const header = { alg: publicJwk.alg, enc: contentAlg, ...(kid ? { kid } : {}), ...(cty ? { cty } : {}), ek: b64u.encode(encapsulated) };
  const h = b64u.encode(JSON.stringify(header));
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv(CONTENT_ALGS[contentAlg], cek, iv);
  c.setAAD(Buffer.from(h, 'ascii'));
  const ct = cat(c.update(plaintext), c.final());
  return [h, b64u.encode(encryptedKey), b64u.encode(iv), b64u.encode(ct), b64u.encode(c.getAuthTag())].join('.');
}

/** Fresh AKP key pair for an HPKE JOSE alg; "priv" is the KEM seed. */
export function hpkeKeyPair(alg, seed) {
  const kemId = JOSE_HPKE[alg][0];
  const sk = seed ?? crypto.randomBytes(KEMS[kemId].nsk);
  const pub = b64u.encode(publicKeyFromSeed(kemId, sk));
  const publicJwk = { kty: 'AKP', alg, pub, use: 'enc' };
  publicJwk.kid = crypto.createHash('sha256').update(JSON.stringify({ alg, kty: 'AKP', pub })).digest('base64url');
  return { publicJwk, privateJwk: { ...publicJwk, priv: b64u.encode(sk) } };
}
