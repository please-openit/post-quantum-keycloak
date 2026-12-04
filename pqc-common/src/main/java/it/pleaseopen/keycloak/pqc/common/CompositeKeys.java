package it.pleaseopen.keycloak.pqc.common;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Arrays;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.sec.ECPrivateKey;
import org.bouncycastle.asn1.sec.SECObjectIdentifiers;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;

/**
 * Composite ML-DSA keys (RFC 10073 serialisation, used as-is by draft-ietf-jose-pq-composite-sigs-07):
 * "priv" = ML-DSA seed (32 bytes) || classical private key, "pub" = ML-DSA public key || classical public key.
 *
 * <p>The public key is always derived from "priv" (ML-DSA KeyGen from the seed, Q = d·G for ECDSA, Ed25519 public
 * key from its seed) so that an imported JWK cannot pair a private key with somebody else's public key. Signing and
 * verification use BouncyCastle's composite {@code Signature}, checked against the draft's test vectors.
 */
public final class CompositeKeys {

    private CompositeKeys() {
    }

    public static byte[] generatePrivateKey(PqAlgorithm alg, SecureRandom random) throws GeneralSecurityException {
        requireComposite(alg);
        // BC's composite generator takes no parameters and draws from its own SecureRandom: random is not used.
        KeyPairGenerator g = KeyPairGenerator.getInstance(alg.jcaName(), JcaProviders.preferred("KeyPairGenerator", alg.jcaName()));
        KeyPair kp = g.generateKeyPair();
        return PrivateKeyInfo.getInstance(kp.getPrivate().getEncoded()).getPrivateKey().getOctets();
    }

    public static KeyPair fromPrivate(PqAlgorithm alg, byte[] priv) throws GeneralSecurityException {
        byte[] pub = publicKeyFromPrivate(alg, priv);
        PublicKey publicKey = PqKeys.publicKeyFromRaw(alg, pub);
        PrivateKey privateKey = PqKeys.privateKeyFromPkcs8(alg, Der.privateKeyInfo(alg.oid(), priv));
        return new KeyPair(publicKey, privateKey);
    }

    public static byte[] publicKeyFromPrivate(PqAlgorithm alg, byte[] priv) throws GeneralSecurityException {
        requireComposite(alg);
        if (priv == null || priv.length != alg.privateKeyLength()) {
            throw new GeneralSecurityException(alg.jose() + " private key must be " + alg.privateKeyLength() + " bytes");
        }
        byte[] seed = Arrays.copyOf(priv, MlDsaKeys.SEED_LENGTH);
        byte[] trad = Arrays.copyOfRange(priv, MlDsaKeys.SEED_LENGTH, priv.length);
        byte[] mldsaPub = MlDsaKeys.publicKeyFromSeed(mlDsa(alg), seed);
        byte[] tradPub = alg == PqAlgorithm.ML_DSA_44_ED25519 ? ed25519Public(trad) : ecPublic(alg, trad);
        byte[] pub = Arrays.copyOf(mldsaPub, mldsaPub.length + tradPub.length);
        System.arraycopy(tradPub, 0, pub, mldsaPub.length, tradPub.length);
        Arrays.fill(seed, (byte) 0);
        Arrays.fill(trad, (byte) 0);
        return pub;
    }

    /** ML-DSA component of a composite algorithm. */
    public static PqAlgorithm mlDsa(PqAlgorithm alg) {
        return switch (alg) {
            case ML_DSA_44_ES256, ML_DSA_44_ED25519 -> PqAlgorithm.ML_DSA_44;
            case ML_DSA_65_ES256, ML_DSA_65_ES384 -> PqAlgorithm.ML_DSA_65;
            case ML_DSA_87_ES384 -> PqAlgorithm.ML_DSA_87;
            default -> throw new IllegalArgumentException(alg.jose() + " is not a composite algorithm");
        };
    }

    private static byte[] ed25519Public(byte[] seed) throws GeneralSecurityException {
        if (seed.length != Ed25519PrivateKeyParameters.KEY_SIZE) {
            throw new GeneralSecurityException("Ed25519 private key must be 32 bytes");
        }
        return new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded();
    }

    private static byte[] ecPublic(PqAlgorithm alg, byte[] der) throws GeneralSecurityException {
        ASN1ObjectIdentifier curve = alg == PqAlgorithm.ML_DSA_44_ES256 || alg == PqAlgorithm.ML_DSA_65_ES256
                ? SECObjectIdentifiers.secp256r1 : SECObjectIdentifiers.secp384r1;
        ECPrivateKey ec;
        try {
            ec = ECPrivateKey.getInstance(der);
        } catch (RuntimeException e) {
            throw new GeneralSecurityException("Classical component is not an RFC 5915 ECPrivateKey", e);
        }
        if (ec.getParametersObject() != null && !curve.equals(ec.getParametersObject())) {
            throw new GeneralSecurityException("ECPrivateKey curve does not match " + alg.jose());
        }
        X9ECParameters params = CustomNamedCurves.getByOID(curve);
        BigInteger d = ec.getKey();
        if (d.signum() <= 0 || d.compareTo(params.getN()) >= 0) {
            throw new GeneralSecurityException("EC private scalar out of range");
        }
        return params.getG().multiply(d).normalize().getEncoded(false);
    }

    private static void requireComposite(PqAlgorithm alg) throws GeneralSecurityException {
        if (alg.family() != PqAlgorithm.Family.COMPOSITE) {
            throw new GeneralSecurityException(alg.jose() + " is not a composite algorithm");
        }
    }
}
