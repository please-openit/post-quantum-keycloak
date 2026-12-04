package it.pleaseopen.keycloak.pqc.common;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Arrays;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;

/**
 * SLH-DSA keys (FIPS 205) from their 4n-byte private key SK.seed || SK.prf || PK.seed || PK.root, the "priv" form of
 * draft-ietf-cose-sphincs-plus. PK.root is always recomputed from the seeds (draft section 6.2, FIPS 205 section 3.1):
 * a private key whose root does not match is rejected. The JDK has no SLH-DSA: BouncyCastle provides the primitive.
 */
public final class SlhDsaKeys {

    private SlhDsaKeys() {
    }

    /** Generates a new private key (4n bytes). */
    public static byte[] generatePrivateKey(PqAlgorithm alg, SecureRandom random) throws GeneralSecurityException {
        requireSlhDsa(alg);
        int n = alg.privateKeyLength() / 4;
        byte[] seeds = new byte[3 * n];
        random.nextBytes(seeds);
        byte[] root = root(alg, seeds);
        byte[] priv = Arrays.copyOf(seeds, 4 * n);
        System.arraycopy(root, 0, priv, 3 * n, n);
        Arrays.fill(seeds, (byte) 0);
        return priv;
    }

    /** Raw public key PK.seed || PK.root of a validated private key. */
    public static byte[] publicKeyFromPrivate(PqAlgorithm alg, byte[] priv) throws GeneralSecurityException {
        validate(alg, priv);
        int n = alg.privateKeyLength() / 4;
        return Arrays.copyOfRange(priv, 2 * n, 4 * n);
    }

    public static KeyPair fromPrivate(PqAlgorithm alg, byte[] priv) throws GeneralSecurityException {
        byte[] pub = publicKeyFromPrivate(alg, priv);
        PublicKey publicKey = PqKeys.publicKeyFromRaw(alg, pub);
        // RFC 9909: the PKCS#8 privateKey OCTET STRING holds the raw 4n-byte key.
        PrivateKey privateKey = PqKeys.privateKeyFromPkcs8(alg, Der.privateKeyInfo(alg.oid(), priv));
        return new KeyPair(publicKey, privateKey);
    }

    private static void validate(PqAlgorithm alg, byte[] priv) throws GeneralSecurityException {
        requireSlhDsa(alg);
        if (priv == null || priv.length != alg.privateKeyLength()) {
            throw new GeneralSecurityException(alg.jose() + " private key must be " + alg.privateKeyLength() + " bytes");
        }
        int n = alg.privateKeyLength() / 4;
        byte[] root = root(alg, Arrays.copyOf(priv, 3 * n));
        if (!MessageDigest.isEqual(root, Arrays.copyOfRange(priv, 3 * n, 4 * n))) {
            throw new GeneralSecurityException("PK.root does not match the one recomputed from SK.seed and PK.seed");
        }
    }

    /** SLH-DSA.KeyGen_internal(SK.seed, SK.prf, PK.seed) and return PK.root. */
    private static byte[] root(PqAlgorithm alg, byte[] seeds) {
        SLHDSAKeyPairGenerator g = new SLHDSAKeyPairGenerator();
        g.init(new SLHDSAKeyGenerationParameters(new SeedsRandom(seeds), parameters(alg)));
        AsymmetricCipherKeyPair kp = g.generateKeyPair();
        byte[] pub = ((SLHDSAPublicKeyParameters) kp.getPublic()).getEncoded();
        int n = alg.privateKeyLength() / 4;
        return Arrays.copyOfRange(pub, n, 2 * n);
    }

    private static SLHDSAParameters parameters(PqAlgorithm alg) {
        return switch (alg) {
            case SLH_DSA_SHA2_128S -> SLHDSAParameters.sha2_128s;
            case SLH_DSA_SHAKE_128S -> SLHDSAParameters.shake_128s;
            case SLH_DSA_SHA2_256S -> SLHDSAParameters.sha2_256s;
            case SLH_DSA_SHAKE_256S -> SLHDSAParameters.shake_256s;
            case SLH_DSA_SHAKE_256F -> SLHDSAParameters.shake_256f;
            default -> throw new IllegalArgumentException(alg.jose());
        };
    }

    private static void requireSlhDsa(PqAlgorithm alg) throws GeneralSecurityException {
        if (alg.family() != PqAlgorithm.Family.SLH_DSA) {
            throw new GeneralSecurityException(alg.jose() + " is not an SLH-DSA algorithm");
        }
    }

    /**
     * Feeds BouncyCastle's key pair generator with the given seeds, in the order it draws them
     * (SK.seed, SK.prf, PK.seed): checked against the draft's JOSE examples.
     */
    private static final class SeedsRandom extends SecureRandom {
        private final byte[] data;
        private int offset;

        SeedsRandom(byte[] data) {
            this.data = data;
        }

        @Override
        public void nextBytes(byte[] bytes) {
            if (offset + bytes.length > data.length) {
                throw new IllegalStateException("SLH-DSA key generation consumed more seed material than provided");
            }
            System.arraycopy(data, offset, bytes, 0, bytes.length);
            offset += bytes.length;
        }
    }
}
