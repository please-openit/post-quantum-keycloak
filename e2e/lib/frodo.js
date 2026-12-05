// FrodoKEM for lib/hpke.js. Neither noble nor Node has FrodoKEM, and the project does not reimplement KEMs: the KEM
// operations run in tools/FrodoKem.java on BouncyCastle (seed expansion rewritten there from ADR 0012), while the
// HPKE key schedule, AEAD and JWE layers stay in JavaScript.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BCPROV = process.env.BCPROV_JAR
  ?? path.join(os.homedir(), '.m2/repository/org/bouncycastle/bcprov-jdk18on/1.86/bcprov-jdk18on-1.86.jar');
let classes;

function run(op, variant, lines) {
  if (!classes) {
    if (!fs.existsSync(BCPROV)) throw new Error(`BouncyCastle jar not found at ${BCPROV} (set BCPROV_JAR)`);
    classes = fs.mkdtempSync(path.join(os.tmpdir(), 'frodokem-e2e-'));
    execFileSync('javac', ['-d', classes, '-cp', BCPROV, path.join(HERE, '../tools/FrodoKem.java')]);
  }
  const out = execFileSync('java', ['-cp', `${BCPROV}${path.delimiter}${classes}`, 'FrodoKem', op, variant], {
    input: lines.map((b) => Buffer.from(b).toString('hex')).join('\n') + '\n', maxBuffer: 1 << 20,
  });
  return out.toString('ascii').trim().split('\n').map((l) => Buffer.from(l.trim(), 'hex'));
}

/** noble-like KEM object; the "secret key" is the 32-byte seed. */
export function frodoKem(variant) {
  return {
    keygen: (seed) => ({ publicKey: run('pub', variant, [seed])[0], secretKey: Buffer.from(seed) }),
    encapsulate: (publicKey) => {
      const [cipherText, sharedSecret] = run('encap', variant, [publicKey]);
      return { cipherText, sharedSecret };
    },
    decapsulate: (cipherText, secretKey) => run('decap', variant, [secretKey, cipherText])[0],
  };
}
