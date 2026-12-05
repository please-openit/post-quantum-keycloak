package it.pleaseopen.keycloak.pqc.common.hpke;

import java.security.SecureRandom;
import java.util.Arrays;

import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;

/**
 * ML-KEM-768 / ML-KEM-1024 for HPKE (draft-ietf-hpke-pq-05, Section 3). The private key is the 64-byte FIPS 203
 * seed d || z; ML-KEM itself is BouncyCastle's.
 */
public final class MlKemHpke implements HpkeKem {

    public static final int ML_KEM_768_ID = 0x0041;
    public static final int ML_KEM_1024_ID = 0x0042;

    public static final MlKemHpke ML_KEM_768 = new MlKemHpke(ML_KEM_768_ID, "ML-KEM-768", MLKEMParameters.ml_kem_768, 1184, 1088);
    public static final MlKemHpke ML_KEM_1024 = new MlKemHpke(ML_KEM_1024_ID, "ML-KEM-1024", MLKEMParameters.ml_kem_1024, 1568, 1568);

    static final int SEED_LENGTH = 64;

    private final int id;
    private final String name;
    private final MLKEMParameters parameters;
    private final int npk;
    private final int nenc;

    private MlKemHpke(int id, String name, MLKEMParameters parameters, int npk, int nenc) {
        this.id = id;
        this.name = name;
        this.parameters = parameters;
        this.npk = npk;
        this.nenc = nenc;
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
        return SEED_LENGTH;
    }

    @Override
    public int publicKeyLength() {
        return npk;
    }

    @Override
    public int encapsulationLength() {
        return nenc;
    }

    MLKEMPrivateKeyParameters privateKey(byte[] seed) {
        HpkeKem.checkLength(seed, SEED_LENGTH, name + " seed");
        // BouncyCastle wipes the arrays it owns on destroy(): hand it a copy.
        return new MLKEMPrivateKeyParameters(parameters, seed.clone());
    }

    @Override
    public byte[] publicKey(byte[] seed) {
        return privateKey(seed).getPublicKey();
    }

    @Override
    public Encapsulation encapsulate(byte[] publicKey, SecureRandom random) {
        HpkeKem.checkLength(publicKey, npk, name + " public key");
        // MLKEMPublicKeyParameters runs the FIPS 203 encapsulation key check (coefficients below q).
        MLKEMPublicKeyParameters pk = new MLKEMPublicKeyParameters(parameters, publicKey.clone());
        SecretWithEncapsulation s = new MLKEMGenerator(random).generateEncapsulated(pk);
        return new Encapsulation(s.getEncapsulation(), s.getSecret());
    }

    @Override
    public byte[] decapsulate(byte[] encapsulation, byte[] seed) {
        HpkeKem.checkLength(encapsulation, nenc, name + " encapsulation");
        MLKEMPrivateKeyParameters sk = privateKey(seed);
        try {
            return new MLKEMExtractor(sk).extractSecret(encapsulation.clone());
        } finally {
            sk.destroy();
        }
    }

    static byte[] concat(byte[]... parts) {
        int len = 0;
        for (byte[] p : parts) {
            len += p.length;
        }
        byte[] out = new byte[len];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, off, p.length);
            off += p.length;
        }
        return out;
    }

    static byte[] slice(byte[] in, int from, int to) {
        return Arrays.copyOfRange(in, from, to);
    }
}
