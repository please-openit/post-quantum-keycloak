package it.pleaseopen.keycloak.pqc.common.hpke;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.util.BigIntegers;

/**
 * ML-KEM + NIST curve hybrid KEMs MLKEM768-P256 (0x0050) and MLKEM1024-P384 (0x0051) of draft-ietf-hpke-pq-05,
 * built as specified by draft-irtf-cfrg-concrete-hybrid-kems (QSF construction):
 *
 * <ul>
 *   <li>private key: 32-byte seed; SHAKE256(seed, 64 + Nseed) = ML-KEM seed (64) || curve seed (Nseed);</li>
 *   <li>curve scalar: first window of the curve seed, read big-endian, that lies in [1, n-1] (rejection sampling,
 *   Nseed = 128 for P-256, 48 for P-384); the same sampling turns encapsulation randomness into the ephemeral
 *   scalar;</li>
 *   <li>public key = pk_ML-KEM || uncompressed point; encapsulation = ct_ML-KEM || uncompressed ephemeral point;</li>
 *   <li>shared secret = SHA3-256(ss_ML-KEM || ss_ECDH || ct_ECDH || pk_ECDH || label), ss_ECDH being the
 *   x-coordinate of the shared point.</li>
 * </ul>
 *
 * Only the combination is ours: ML-KEM, the curve arithmetic, SHAKE256 and SHA3-256 are BouncyCastle's. The
 * construction is checked against the hpke-pq and jose-hpke-pq-pqt test vectors.
 */
public final class QsfHybridKem implements HpkeKem {

    public static final int MLKEM768_P256_ID = 0x0050;
    public static final int MLKEM1024_P384_ID = 0x0051;

    public static final QsfHybridKem MLKEM768_P256 = new QsfHybridKem(MLKEM768_P256_ID, "MLKEM768-P256", MlKemHpke.ML_KEM_768, "P-256", 32, 128);
    public static final QsfHybridKem MLKEM1024_P384 = new QsfHybridKem(MLKEM1024_P384_ID, "MLKEM1024-P384", MlKemHpke.ML_KEM_1024, "P-384", 48, 48);

    private final int id;
    private final String name;
    private final MlKemHpke mlkem;
    private final X9ECParameters curve;
    private final int scalarLength;
    private final int pointLength;
    private final int nseed;
    private final byte[] label;

    private QsfHybridKem(int id, String name, MlKemHpke mlkem, String curveName, int scalarLength, int nseed) {
        this.id = id;
        this.name = name;
        this.mlkem = mlkem;
        this.curve = CustomNamedCurves.getByName(curveName);
        this.scalarLength = scalarLength;
        this.pointLength = 1 + 2 * scalarLength;
        this.nseed = nseed;
        this.label = name.getBytes(StandardCharsets.US_ASCII);
    }

    @Override
    public int id() {
        return id;
    }

    @Override
    public String name() {
        return name;
    }

    @Override
    public int privateKeyLength() {
        return 32;
    }

    @Override
    public int publicKeyLength() {
        return mlkem.publicKeyLength() + pointLength;
    }

    @Override
    public int encapsulationLength() {
        return mlkem.encapsulationLength() + pointLength;
    }

    private record Expanded(byte[] mlkemSeed, BigInteger scalar) {
        void wipe() {
            Arrays.fill(mlkemSeed, (byte) 0);
        }
    }

    private Expanded expand(byte[] seed) {
        HpkeKem.checkLength(seed, 32, name + " seed");
        byte[] out = new byte[MlKemHpke.SEED_LENGTH + nseed];
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(seed, 0, seed.length);
        shake.doFinal(out, 0, out.length);
        try {
            return new Expanded(Arrays.copyOfRange(out, 0, MlKemHpke.SEED_LENGTH),
                    sampleScalar(Arrays.copyOfRange(out, MlKemHpke.SEED_LENGTH, out.length)));
        } finally {
            Arrays.fill(out, (byte) 0);
        }
    }

    /** First scalar-sized big-endian window in [1, n-1]; fails rather than reducing modulo n. */
    private BigInteger sampleScalar(byte[] randomness) {
        BigInteger n = curve.getN();
        try {
            for (int off = 0; off + scalarLength <= randomness.length; off += scalarLength) {
                BigInteger k = new BigInteger(1, Arrays.copyOfRange(randomness, off, off + scalarLength));
                if (k.signum() > 0 && k.compareTo(n) < 0) {
                    return k;
                }
            }
            throw new IllegalStateException(name + ": rejection sampling failed");
        } finally {
            Arrays.fill(randomness, (byte) 0);
        }
    }

    private byte[] point(BigInteger scalar) {
        return curve.getG().multiply(scalar).normalize().getEncoded(false);
    }

    private ECPoint decodePoint(byte[] encoded) {
        // decodePoint checks that the point is on the curve; the curves have cofactor 1.
        ECPoint p = curve.getCurve().decodePoint(encoded).normalize();
        if (p.isInfinity() || encoded.length != pointLength || encoded[0] != 0x04) {
            throw new IllegalArgumentException(name + ": invalid curve point");
        }
        return p;
    }

    private byte[] sharedX(ECPoint peer, BigInteger scalar) {
        ECPoint s = peer.multiply(scalar).normalize();
        if (s.isInfinity()) {
            throw new IllegalArgumentException(name + ": ECDH result is the point at infinity");
        }
        return BigIntegers.asUnsignedByteArray(scalarLength, s.getAffineXCoord().toBigInteger());
    }

    private byte[] combine(byte[] ssPq, byte[] ssT, byte[] ctT, byte[] pkT) {
        SHA3Digest sha3 = new SHA3Digest(256);
        for (byte[] part : new byte[][] { ssPq, ssT, ctT, pkT, label }) {
            sha3.update(part, 0, part.length);
        }
        byte[] out = new byte[32];
        sha3.doFinal(out, 0);
        return out;
    }

    @Override
    public byte[] publicKey(byte[] seed) {
        Expanded e = expand(seed);
        try {
            return MlKemHpke.concat(mlkem.publicKey(e.mlkemSeed()), point(e.scalar()));
        } finally {
            e.wipe();
        }
    }

    @Override
    public Encapsulation encapsulate(byte[] publicKey, SecureRandom random) {
        HpkeKem.checkLength(publicKey, publicKeyLength(), name + " public key");
        int split = mlkem.publicKeyLength();
        byte[] pkPq = MlKemHpke.slice(publicKey, 0, split);
        byte[] pkT = MlKemHpke.slice(publicKey, split, publicKey.length);
        ECPoint peer = decodePoint(pkT);
        Encapsulation pq = mlkem.encapsulate(pkPq, random);
        byte[] rand = new byte[nseed];
        random.nextBytes(rand);
        BigInteger ephemeral = sampleScalar(rand);
        byte[] ctT = point(ephemeral);
        byte[] ssT = sharedX(peer, ephemeral);
        try {
            return new Encapsulation(MlKemHpke.concat(pq.encapsulation(), ctT), combine(pq.sharedSecret(), ssT, ctT, pkT));
        } finally {
            Arrays.fill(ssT, (byte) 0);
            Arrays.fill(pq.sharedSecret(), (byte) 0);
        }
    }

    @Override
    public byte[] decapsulate(byte[] encapsulation, byte[] seed) {
        HpkeKem.checkLength(encapsulation, encapsulationLength(), name + " encapsulation");
        int split = mlkem.encapsulationLength();
        byte[] ctPq = MlKemHpke.slice(encapsulation, 0, split);
        byte[] ctT = MlKemHpke.slice(encapsulation, split, encapsulation.length);
        Expanded e = expand(seed);
        try {
            ECPoint peer = decodePoint(ctT);
            byte[] pkT = point(e.scalar());
            byte[] ssPq = mlkem.decapsulate(ctPq, e.mlkemSeed());
            byte[] ssT = sharedX(peer, e.scalar());
            try {
                return combine(ssPq, ssT, ctT, pkT);
            } finally {
                Arrays.fill(ssPq, (byte) 0);
                Arrays.fill(ssT, (byte) 0);
            }
        } finally {
            e.wipe();
        }
    }
}
