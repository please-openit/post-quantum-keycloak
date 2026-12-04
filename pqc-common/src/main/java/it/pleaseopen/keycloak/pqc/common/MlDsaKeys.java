package it.pleaseopen.keycloak.pqc.common;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;

import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;

/**
 * ML-DSA keys derived from their 32-byte seed (FIPS 204 ML-DSA.KeyGen_internal), the private key form of
 * RFC 9964 ("priv") and RFC 9881.
 *
 * <p>The JDK (24+) signs and verifies, but its PKCS#8 import of a seed-only key depends on the JDK release.
 * The seed is therefore expanded by BouncyCastle and handed to the JDK key factory in the RFC 9881
 * {@code expandedKey} form, accepted by every JDK with ML-DSA.
 */
public final class MlDsaKeys {

    public static final int SEED_LENGTH = 32;

    private MlDsaKeys() {
    }

    public static byte[] generateSeed(SecureRandom random) {
        byte[] seed = new byte[SEED_LENGTH];
        random.nextBytes(seed);
        return seed;
    }

    public static KeyPair fromSeed(PqAlgorithm alg, byte[] seed) throws GeneralSecurityException {
        requireMlDsa(alg);
        if (seed == null || seed.length != SEED_LENGTH) {
            throw new GeneralSecurityException("ML-DSA seed must be " + SEED_LENGTH + " bytes");
        }
        MLDSAPrivateKeyParameters sk = new MLDSAPrivateKeyParameters(parameters(alg), seed.clone()); // BC keeps and wipes the array
        try {
            byte[] expanded = sk.getParametersWithFormat(MLDSAPrivateKeyParameters.EXPANDED_KEY).getEncoded();
            PublicKey publicKey = PqKeys.publicKeyFromRaw(alg, sk.getPublicKey().clone());
            PrivateKey privateKey = PqKeys.privateKeyFromPkcs8(alg, Der.privateKeyInfo(alg.oid(), Der.octetString(expanded)));
            return new KeyPair(publicKey, privateKey);
        } finally {
            sk.destroy();
        }
    }

    /** Raw public key derived from the seed, without building JCA keys. */
    public static byte[] publicKeyFromSeed(PqAlgorithm alg, byte[] seed) throws GeneralSecurityException {
        requireMlDsa(alg);
        if (seed == null || seed.length != SEED_LENGTH) {
            throw new GeneralSecurityException("ML-DSA seed must be " + SEED_LENGTH + " bytes");
        }
        MLDSAPrivateKeyParameters sk = new MLDSAPrivateKeyParameters(parameters(alg), seed.clone()); // BC keeps and wipes the array
        try {
            // destroy() wipes the arrays returned by the getters: copy before.
            return sk.getPublicKey().clone();
        } finally {
            sk.destroy();
        }
    }

    private static MLDSAParameters parameters(PqAlgorithm alg) {
        return switch (alg) {
            case ML_DSA_44 -> MLDSAParameters.ml_dsa_44;
            case ML_DSA_65 -> MLDSAParameters.ml_dsa_65;
            case ML_DSA_87 -> MLDSAParameters.ml_dsa_87;
            default -> throw new IllegalArgumentException(alg.jose());
        };
    }

    private static void requireMlDsa(PqAlgorithm alg) throws GeneralSecurityException {
        if (alg.family() != PqAlgorithm.Family.ML_DSA) {
            throw new GeneralSecurityException(alg.jose() + " is not an ML-DSA algorithm");
        }
    }
}
