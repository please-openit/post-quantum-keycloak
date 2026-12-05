// Software WebAuthn authenticator with ML-DSA credentials (COSE -48/-49/-50, draft-ietf-cose-dilithium), injected in
// Puppeteer pages in place of navigator.credentials: no browser or security key offers ML-DSA yet, and Chrome's
// virtual authenticator only knows ES256/RS256/EdDSA. Keys and signatures come from noble; CBOR is encoded here
// (definite lengths, CTAP2 canonical key order). Every field can be bent to test the relying party's checks.
import crypto from 'node:crypto';
import { ML_DSA } from './pq.js';

const COSE_ALG = { 'ML-DSA-44': -48, 'ML-DSA-65': -49, 'ML-DSA-87': -50 };
const b64u = (b) => Buffer.from(b).toString('base64url');
const fromB64u = (s) => Buffer.from(s, 'base64url');

/** Minimal CBOR encoder: unsigned/negative integers, byte and text strings, arrays, maps (Map or object). */
export function cbor(value) {
  const head = (major, n) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 0x100) return Buffer.from([(major << 5) | 24, n]);
    if (n < 0x10000) return Buffer.from([(major << 5) | 25, n >> 8, n & 0xff]);
    const b = Buffer.alloc(5);
    b[0] = (major << 5) | 26;
    b.writeUInt32BE(n, 1);
    return b;
  };
  if (typeof value === 'number') return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (typeof value === 'boolean') return Buffer.from([value ? 0xf5 : 0xf4]);
  if (typeof value === 'string') {
    const b = Buffer.from(value, 'utf8');
    return Buffer.concat([head(3, b.length), b]);
  }
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) return Buffer.concat([head(2, value.length), Buffer.from(value)]);
  if (Array.isArray(value)) return Buffer.concat([head(4, value.length), ...value.map(cbor)]);
  const entries = value instanceof Map ? [...value.entries()] : Object.entries(value);
  return Buffer.concat([head(5, entries.length), ...entries.flatMap(([k, v]) => [cbor(k), cbor(v)])]);
}

const sha256 = (b) => crypto.createHash('sha256').update(b).digest();

export class SoftAuthenticator {
  constructor({ alg = 'ML-DSA-65', fmt = 'packed' } = {}) {
    this.alg = alg;
    this.fmt = fmt;
    this.credentials = new Map(); // b64u id -> { secretKey, publicKey, rpId, userHandle, signCount }
    this.flags = 0x01 | 0x04; // UP | UV
    this.counterStep = 1;
    this.tamper = {}; // { origin, rpId, challenge, signWithOtherKey, type }
    this.calls = [];
  }

  authData(rpId, flags, signCount, attested) {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(signCount >>> 0);
    const parts = [sha256(Buffer.from(this.tamper.rpId ?? rpId)), Buffer.from([flags]), counter];
    if (attested) {
      const id = fromB64u(attested.id);
      const len = Buffer.alloc(2);
      len.writeUInt16BE(id.length);
      parts.push(Buffer.alloc(16), len, id, cbor(new Map([[1, 7], [3, COSE_ALG[this.alg]], [-1, attested.publicKey]])));
    }
    return Buffer.concat(parts);
  }

  clientData(type, challenge, origin) {
    return Buffer.from(JSON.stringify({
      type: this.tamper.type ?? type, challenge: this.tamper.challenge ?? challenge, origin: this.tamper.origin ?? origin, crossOrigin: false,
    }));
  }

  sign(secretKey, message) {
    const key = this.tamper.signWithOtherKey ? ML_DSA[this.alg].keygen(crypto.randomBytes(32)).secretKey : secretKey;
    return Buffer.from(ML_DSA[this.alg].sign(message, key));
  }

  /** navigator.credentials.create(), options already decoded to base64url strings. */
  create(options, origin) {
    this.calls.push({ op: 'create', options });
    const offered = options.pubKeyCredParams.map((p) => p.alg);
    if (!offered.includes(COSE_ALG[this.alg])) throw Object.assign(new Error(`${this.alg} not offered`), { name: 'NotSupportedError' });
    if (options.excludeCredentials?.some((c) => this.credentials.has(c.id))) {
      throw Object.assign(new Error('credential already registered'), { name: 'InvalidStateError' });
    }
    const { publicKey, secretKey } = ML_DSA[this.alg].keygen(crypto.randomBytes(32));
    const id = b64u(crypto.randomBytes(32));
    const rpId = options.rp.id;
    const cred = { secretKey, publicKey, rpId, userHandle: options.user.id, signCount: 0 };
    const clientDataJSON = this.clientData('webauthn.create', options.challenge, origin);
    const authData = this.authData(rpId, this.flags | 0x40, 0, { id, publicKey });
    const attStmt = this.fmt === 'packed'
      ? { alg: COSE_ALG[this.alg], sig: this.sign(secretKey, Buffer.concat([authData, sha256(clientDataJSON)])) }
      : {};
    this.credentials.set(id, cred);
    return {
      id, type: 'public-key',
      response: { clientDataJSON: b64u(clientDataJSON), attestationObject: b64u(cbor({ fmt: this.fmt, attStmt, authData })) },
    };
  }

  /** navigator.credentials.get(). */
  get(options, origin) {
    this.calls.push({ op: 'get', options });
    const id = (options.allowCredentials ?? []).map((c) => c.id).find((i) => this.credentials.has(i));
    if (!id) throw Object.assign(new Error('no matching credential'), { name: 'NotAllowedError' });
    const cred = this.credentials.get(id);
    cred.signCount += this.counterStep;
    const clientDataJSON = this.clientData('webauthn.get', options.challenge, origin);
    const authenticatorData = this.authData(options.rpId ?? cred.rpId, this.flags, cred.signCount);
    const signature = this.sign(cred.secretKey, Buffer.concat([authenticatorData, sha256(clientDataJSON)]));
    return {
      id, type: 'public-key',
      response: { clientDataJSON: b64u(clientDataJSON), authenticatorData: b64u(authenticatorData), signature: b64u(signature), userHandle: cred.userHandle },
    };
  }
}

/** Replaces navigator.credentials in every document of the page by calls to `authenticator` in Node. */
export async function installAuthenticator(page, authenticator) {
  await page.exposeFunction('__pqcWebAuthn', (op, optionsJson, origin) => {
    try {
      return { ok: authenticator[op](JSON.parse(optionsJson), origin) };
    } catch (e) {
      return { error: { name: e.name ?? 'Error', message: e.message } };
    }
  });
  await page.evaluateOnNewDocument(() => {
    const enc = (b) => btoa(String.fromCharCode(...new Uint8Array(b instanceof ArrayBuffer ? b : b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength))))
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    const dec = (s) => {
      const b64 = s.replace(/-/g, '+').replace(/_/g, '/');
      return Uint8Array.from(atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4)), (c) => c.charCodeAt(0)).buffer;
    };
    const toJson = (o) => JSON.stringify(o, (k, v) => (v instanceof ArrayBuffer || ArrayBuffer.isView(v) ? enc(v) : v));
    const call = async (op, options) => {
      const r = await window.__pqcWebAuthn(op, toJson(options.publicKey), location.origin);
      if (r.error) throw new DOMException(r.error.message, r.error.name);
      const c = r.ok;
      const response = Object.fromEntries(Object.entries(c.response).map(([k, v]) => [k, v ? dec(v) : null]));
      return { id: c.id, rawId: dec(c.id), type: c.type, response, getClientExtensionResults: () => ({}) };
    };
    Object.defineProperty(navigator, 'credentials', {
      value: { create: (o) => call('create', o), get: (o) => call('get', o) }, configurable: true,
    });
  });
}
