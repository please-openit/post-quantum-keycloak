package it.pleaseopen.keycloak.pqc.common;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.SecureRandom;

/** Family-independent access to the JWK "priv" material of post-quantum signature keys. */
public final class PqKeyMaterial {

    private PqKeyMaterial() {
    }

    public static byte[] generate(PqAlgorithm alg, SecureRandom random) throws GeneralSecurityException {
        return switch (alg.family()) {
            case ML_DSA -> MlDsaKeys.generateSeed(random);
            case SLH_DSA -> SlhDsaKeys.generatePrivateKey(alg, random);
            case COMPOSITE -> CompositeKeys.generatePrivateKey(alg, random);
        };
    }

    public static KeyPair keyPair(PqAlgorithm alg, byte[] priv) throws GeneralSecurityException {
        return switch (alg.family()) {
            case ML_DSA -> MlDsaKeys.fromSeed(alg, priv);
            case SLH_DSA -> SlhDsaKeys.fromPrivate(alg, priv);
            case COMPOSITE -> CompositeKeys.fromPrivate(alg, priv);
        };
    }

    /** Raw public key ("pub") derived from "priv", validating the private key on the way. */
    public static byte[] publicKey(PqAlgorithm alg, byte[] priv) throws GeneralSecurityException {
        return switch (alg.family()) {
            case ML_DSA -> MlDsaKeys.publicKeyFromSeed(alg, priv);
            case SLH_DSA -> SlhDsaKeys.publicKeyFromPrivate(alg, priv);
            case COMPOSITE -> CompositeKeys.publicKeyFromPrivate(alg, priv);
        };
    }
}
