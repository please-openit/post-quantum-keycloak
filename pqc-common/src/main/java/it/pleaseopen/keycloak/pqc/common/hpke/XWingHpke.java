package it.pleaseopen.keycloak.pqc.common.hpke;

import java.security.SecureRandom;
import java.util.Arrays;

import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMExtractor;
import org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator;
import org.bouncycastle.pqc.crypto.xwing.XWingPrivateKeyParameters;
import org.bouncycastle.pqc.crypto.xwing.XWingPublicKeyParameters;

/**
 * MLKEM768-X25519 (kem_id 0x647a), i.e. X-Wing (draft-connolly-cfrg-xwing-kem), as registered for HPKE by
 * draft-ietf-hpke-pq-05. BouncyCastle implements X-Wing; the private key is its 32-byte seed.
 */
public final class XWingHpke implements HpkeKem {

    public static final int ID = 0x647a;
    public static final XWingHpke INSTANCE = new XWingHpke();

    private XWingHpke() {
    }

    @Override
    public int id() {
        return ID;
    }

    @Override
    public String name() {
        return "MLKEM768-X25519";
    }

    @Override
    public int privateKeyLength() {
        return 32;
    }

    @Override
    public int publicKeyLength() {
        return 1216;
    }

    @Override
    public int encapsulationLength() {
        return 1120;
    }

    @Override
    public byte[] publicKey(byte[] seed) {
        HpkeKem.checkLength(seed, 32, "X-Wing seed");
        // X-Wing key generation: SHAKE256(seed, 96) = ML-KEM-768 seed (64) || X25519 secret key (32);
        // public key = ML-KEM-768 public key || X25519 public key. BouncyCastle does not expose it from the seed.
        byte[] expanded = new byte[96];
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(seed, 0, seed.length);
        shake.doFinal(expanded, 0, expanded.length);
        try {
            byte[] mlkemPub = new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, Arrays.copyOfRange(expanded, 0, 64)).getPublicKey();
            byte[] x25519Pub = new X25519PrivateKeyParameters(expanded, 64).generatePublicKey().getEncoded();
            return MlKemHpke.concat(mlkemPub, x25519Pub);
        } finally {
            Arrays.fill(expanded, (byte) 0);
        }
    }

    @Override
    public Encapsulation encapsulate(byte[] publicKey, SecureRandom random) {
        HpkeKem.checkLength(publicKey, publicKeyLength(), "X-Wing public key");
        SecretWithEncapsulation s = new XWingKEMGenerator(random).generateEncapsulated(new XWingPublicKeyParameters(publicKey.clone()));
        return new Encapsulation(s.getEncapsulation(), s.getSecret());
    }

    @Override
    public byte[] decapsulate(byte[] encapsulation, byte[] seed) {
        HpkeKem.checkLength(encapsulation, encapsulationLength(), "X-Wing encapsulation");
        HpkeKem.checkLength(seed, 32, "X-Wing seed");
        return new XWingKEMExtractor(new XWingPrivateKeyParameters(seed.clone())).extractSecret(encapsulation.clone());
    }
}
