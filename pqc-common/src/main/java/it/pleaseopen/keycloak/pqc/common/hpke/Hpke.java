package it.pleaseopen.keycloak.pqc.common.hpke;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.digests.SHAKEDigest;

/**
 * HPKE single-shot base mode with a one-stage KDF (draft-ietf-hpke-hpke-06 Section 5.1, SHAKE KDFs of
 * draft-ietf-hpke-pq-05 Section 5). This is protocol glue only: the KEMs, SHAKE and AES-GCM are BouncyCastle's or
 * the JDK's.
 *
 * <pre>
 * LabeledDerive(ikm, label, context, L) = SHAKE(ikm || "HPKE-v1" || suite_id || I2OSP(len(label), 2) || label
 *                                               || I2OSP(L, 2) || context, L)
 * secret  = LabeledDerive(lp(psk) || lp(shared_secret), "secret", mode || lp(psk_id) || lp(info), Nk + Nn + Nh)
 * key     = secret[0:Nk], base_nonce = secret[Nk:Nk+Nn], exporter_secret = secret[Nk+Nn:]
 * </pre>
 *
 * Single-shot Seal/Open use sequence number 0, so the nonce is base_nonce. PSK mode is not implemented: JOSE uses it
 * only with "psk_id", which Keycloak never sends.
 */
public final class Hpke {

    public enum Kdf {
        SHAKE128(0x0010, 128, 32), SHAKE256(0x0011, 256, 64);

        final int id;
        final int bits;
        final int nh;

        Kdf(int id, int bits, int nh) {
            this.id = id;
            this.bits = bits;
            this.nh = nh;
        }

        public int id() {
            return id;
        }

        public static Kdf byId(int id) {
            for (Kdf k : values()) {
                if (k.id == id) {
                    return k;
                }
            }
            throw new IllegalArgumentException("Unsupported one-stage KDF 0x" + Integer.toHexString(id));
        }
    }

    public enum Aead {
        AES_128_GCM(0x0001, 16), AES_256_GCM(0x0002, 32);

        final int id;
        final int nk;

        Aead(int id, int nk) {
            this.id = id;
            this.nk = nk;
        }

        public int id() {
            return id;
        }

        public static Aead byId(int id) {
            for (Aead a : values()) {
                if (a.id == id) {
                    return a;
                }
            }
            throw new IllegalArgumentException("Unsupported AEAD 0x" + Integer.toHexString(id));
        }
    }

    static final int NN = 12;
    private static final byte[] HPKE_V1 = "HPKE-v1".getBytes(StandardCharsets.US_ASCII);

    private final HpkeKem kem;
    private final Kdf kdf;
    private final Aead aead;
    private final byte[] suiteId;

    public Hpke(HpkeKem kem, Kdf kdf, Aead aead) {
        this.kem = kem;
        this.kdf = kdf;
        this.aead = aead;
        this.suiteId = MlKemHpke.concat("HPKE".getBytes(StandardCharsets.US_ASCII), i2osp2(kem.id()), i2osp2(kdf.id), i2osp2(aead.id));
    }

    public HpkeKem kem() {
        return kem;
    }

    public record Sealed(byte[] encapsulation, byte[] ciphertext) {
    }

    /** Key schedule output, exposed for test vectors. */
    public record Context(byte[] key, byte[] baseNonce, byte[] exporterSecret) {
    }

    public Sealed seal(byte[] publicKey, byte[] info, byte[] aad, byte[] plaintext, SecureRandom random) {
        HpkeKem.Encapsulation e = kem.encapsulate(publicKey, random);
        Context ctx = keySchedule(e.sharedSecret(), info);
        Arrays.fill(e.sharedSecret(), (byte) 0);
        try {
            return new Sealed(e.encapsulation(), aead(Cipher.ENCRYPT_MODE, ctx, aad, plaintext, 0));
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("AES-GCM encryption failed", ex);
        } finally {
            wipe(ctx);
        }
    }

    public byte[] open(byte[] encapsulation, byte[] privateKeySeed, byte[] info, byte[] aad, byte[] ciphertext) throws GeneralSecurityException {
        byte[] ss = kem.decapsulate(encapsulation, privateKeySeed);
        Context ctx = keySchedule(ss, info);
        Arrays.fill(ss, (byte) 0);
        try {
            return aead(Cipher.DECRYPT_MODE, ctx, aad, ciphertext, 0);
        } finally {
            wipe(ctx);
        }
    }

    public Context keySchedule(byte[] sharedSecret, byte[] info) {
        if (info.length > 0xffff) {
            throw new IllegalArgumentException("info too long");
        }
        byte[] secrets = MlKemHpke.concat(lengthPrefixed(new byte[0]), lengthPrefixed(sharedSecret));
        byte[] context = MlKemHpke.concat(new byte[] { 0x00 }, lengthPrefixed(new byte[0]), lengthPrefixed(info));
        byte[] secret = labeledDerive(kdf, suiteId, secrets, "secret", context, aead.nk + NN + kdf.nh);
        try {
            return new Context(Arrays.copyOfRange(secret, 0, aead.nk), Arrays.copyOfRange(secret, aead.nk, aead.nk + NN),
                    Arrays.copyOfRange(secret, aead.nk + NN, secret.length));
        } finally {
            Arrays.fill(secret, (byte) 0);
            Arrays.fill(secrets, (byte) 0);
        }
    }

    public byte[] export(Context ctx, byte[] exporterContext, int length) {
        return labeledDerive(kdf, suiteId, ctx.exporterSecret(), "sec", exporterContext, length);
    }

    /** Opens the message with the given sequence number (test vectors only; Seal/Open above use 0). */
    public byte[] open(Context ctx, byte[] aad, byte[] ciphertext, int seq) throws GeneralSecurityException {
        return aead(Cipher.DECRYPT_MODE, ctx, aad, ciphertext, seq);
    }

    /** DeriveKeyPair(ikm) of draft-ietf-hpke-pq-05: the private key seed, SHAKE256-derived under the KEM suite id. */
    public static byte[] deriveKeyPairSeed(HpkeKem kem, byte[] ikm) {
        byte[] kemSuite = MlKemHpke.concat("KEM".getBytes(StandardCharsets.US_ASCII), i2osp2(kem.id()));
        return labeledDerive(Kdf.SHAKE256, kemSuite, ikm, "DeriveKeyPair", new byte[0], kem.privateKeyLength());
    }

    private static byte[] aead(int mode, Context ctx, byte[] aad, byte[] input, int seq) throws GeneralSecurityException {
        byte[] nonce = ctx.baseNonce().clone();
        for (int i = 0; i < 4; i++) {
            nonce[NN - 1 - i] ^= (byte) (seq >>> (8 * i));
        }
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(mode, new SecretKeySpec(ctx.key(), "AES"), new GCMParameterSpec(128, nonce));
        c.updateAAD(aad);
        return c.doFinal(input);
    }

    static byte[] labeledDerive(Kdf kdf, byte[] suiteId, byte[] ikm, String label, byte[] context, int length) {
        byte[] l = label.getBytes(StandardCharsets.US_ASCII);
        SHAKEDigest shake = new SHAKEDigest(kdf.bits);
        for (byte[] part : new byte[][] { ikm, HPKE_V1, suiteId, lengthPrefixed(l), i2osp2(length), context }) {
            shake.update(part, 0, part.length);
        }
        byte[] out = new byte[length];
        shake.doFinal(out, 0, length);
        return out;
    }

    static byte[] lengthPrefixed(byte[] x) {
        if (x.length > 0xffff) {
            throw new IllegalArgumentException("value too long");
        }
        return MlKemHpke.concat(i2osp2(x.length), x);
    }

    static byte[] i2osp2(int v) {
        return new byte[] { (byte) (v >>> 8), (byte) v };
    }

    private static void wipe(Context ctx) {
        Arrays.fill(ctx.key(), (byte) 0);
        Arrays.fill(ctx.baseNonce(), (byte) 0);
        Arrays.fill(ctx.exporterSecret(), (byte) 0);
    }
}
