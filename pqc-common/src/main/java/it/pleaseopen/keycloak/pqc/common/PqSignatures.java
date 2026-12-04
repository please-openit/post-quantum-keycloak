package it.pleaseopen.keycloak.pqc.common;

import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;

/** Sign / verify with the algorithm bound to the key, never with an algorithm inferred from untrusted input. */
public final class PqSignatures {

    private PqSignatures() {
    }

    public static byte[] sign(PqAlgorithm alg, PrivateKey key, byte[] data) throws GeneralSecurityException {
        Signature s = JcaProviders.signature(alg.jcaName());
        s.initSign(key);
        s.update(data);
        return s.sign();
    }

    /**
     * @return {@code false} for a wrong signature or a signature of the wrong length; throws only when the key does
     *         not belong to {@code alg}
     */
    public static boolean verify(PqAlgorithm alg, PublicKey key, byte[] data, byte[] signature) throws GeneralSecurityException {
        PqKeys.requireAlgorithm(key, alg);
        if (signature == null || signature.length == 0
                || (alg.fixedSignatureLength() ? signature.length != alg.signatureLength() : signature.length > alg.signatureLength())) {
            return false;
        }
        Signature s = JcaProviders.signature(alg.jcaName());
        s.initVerify(key);
        s.update(data);
        try {
            return s.verify(signature);
        } catch (java.security.SignatureException e) {
            return false;
        }
    }
}
