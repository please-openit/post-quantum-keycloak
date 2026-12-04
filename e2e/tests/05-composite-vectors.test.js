// The Node composite implementation used to check Keycloak is itself checked against the draft's vectors first.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { compositeVerify, compositeMessage, compositeKeyPair, akpThumbprint } from '../lib/pq.js';

const vectors = JSON.parse(readFileSync(new URL('../fixtures/draft-jose-pq-composite-sigs-07-vectors.json', import.meta.url)));
const hex = (s) => Buffer.from(s, 'hex');

for (const v of vectors) {
  const alg = v.jwk.alg;
  test(`draft-07 A.1 ${alg}: message representative, signature and kid`, () => {
    const [h, p, s] = v.jws.split('.');
    const input = Buffer.from(`${h}.${p}`, 'ascii');
    assert.deepEqual(compositeMessage(alg, input), hex(v.raw_message_representative));
    assert.ok(compositeVerify(alg, Buffer.from(v.jwk.pub, 'base64url'), input, Buffer.from(s, 'base64url')));
    const bad = Buffer.from(s, 'base64url');
    bad[bad.length - 5] ^= 1;
    assert.equal(compositeVerify(alg, Buffer.from(v.jwk.pub, 'base64url'), input, bad), false);
    assert.equal(akpThumbprint(v.jwk), v.jwk.kid);
  });
}

test('locally generated composite keys round-trip', () => {
  for (const alg of ['ML-DSA-87-ES384', 'ML-DSA-44-Ed25519']) {
    const kp = compositeKeyPair(alg);
    const sig = kp.sign(Buffer.from('x'));
    assert.ok(compositeVerify(alg, Buffer.from(kp.publicJwk.pub, 'base64url'), Buffer.from('x'), sig));
  }
});
