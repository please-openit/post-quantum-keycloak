// Validates the independent JavaScript HPKE / JWE HPKE implementation (lib/hpke.js) against the published test vectors
// before it is used to check Keycloak in 15-jwe-hpke.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { KEMS, KDFS, AEADS, deriveKeyPair, decap, keySchedule, exportSecret, _aeadOpen, decryptJwe, encryptJwe, hpkeKeyPair, recipientStructure } from '../lib/hpke.js';

const load = (f) => JSON.parse(readFileSync(new URL(`../fixtures/${f}`, import.meta.url)));
const hex = (s) => Buffer.from(s, 'hex');

for (const v of load('hpke-pq-05-vectors.json')) {
  test(`draft-ietf-hpke-pq-05 vector kem 0x${v.kem_id.toString(16)} kdf 0x${v.kdf_id.toString(16)} aead 0x${v.aead_id.toString(16)}`, () => {
    const kp = deriveKeyPair(v.kem_id, hex(v.ikmR));
    assert.equal(kp.sk.toString('hex'), v.skRm);
    assert.equal(kp.pk.toString('hex'), v.pkRm);
    const ss = decap(v.kem_id, hex(v.enc), hex(v.skRm));
    assert.equal(ss.toString('hex'), v.shared_secret);
    if (!KDFS[v.kdf_id] || !AEADS[v.aead_id]) return; // two-stage KDF or ChaCha20: not used by JOSE HPKE-pq
    const ctx = keySchedule([v.kem_id, v.kdf_id, v.aead_id], ss, hex(v.info));
    assert.equal(ctx.key.toString('hex'), v.key);
    assert.equal(ctx.baseNonce.toString('hex'), v.base_nonce);
    v.encryptions.forEach((e, seq) => assert.equal(_aeadOpen(ctx, hex(e.aad), hex(e.ct), seq).toString('hex'), e.pt));
    for (const x of v.exports) assert.equal(exportSecret(ctx, hex(x.exporter_context), x.L).toString('hex'), x.exported_value);
  });
}

test('every registered KEM has a vector (FrodoKEM private ids excepted: no vectors exist)', () => {
  const covered = new Set(load('hpke-pq-05-vectors.json').map((v) => v.kem_id));
  for (const id of Object.keys(KEMS).map(Number).filter((i) => i < 0xff00)) assert.ok(covered.has(id), `kem 0x${id.toString(16)}`);
});

for (const v of load('jose-hpke-pq-pqt-02-vectors.json')) {
  test(`draft-ietf-jose-hpke-pq-pqt-02 example ${v.alg} decrypts`, () => {
    const { plaintext } = decryptJwe(v.compact, v.jwk);
    assert.match(plaintext.toString('utf8'), /^You can trust us/);
  });
}

test('Recipient_structure matches draft-ietf-jose-hpke-encrypt-22 Section 6.1.1', () => {
  assert.equal(recipientStructure('A128GCM').toString('hex'), '4a4f53452d48504b452072637074ff4131323847434dff');
});

test('encrypt / decrypt round trip for every -KE algorithm', () => {
  for (const alg of ['HPKE-8-KE', 'HPKE-9-KE', 'HPKE-10-KE', 'HPKE-12-KE', 'HPKE-13-KE']) {
    const kp = hpkeKeyPair(alg);
    assert.equal(decryptJwe(encryptJwe(Buffer.from('hi'), kp.publicJwk), kp.privateJwk).plaintext.toString(), 'hi');
  }
});
