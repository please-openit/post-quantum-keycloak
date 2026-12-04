package it.pleaseopen.keycloak.pqc.jws;

import java.security.PublicKey;

import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import it.pleaseopen.keycloak.pqc.common.PqSignatures;
import org.keycloak.common.VerificationException;
import org.keycloak.crypto.KeyType;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureVerifierContext;

/**
 * Verifies a post-quantum JWS. The key must be an AKP key whose declared algorithm (when present) and actual
 * encoding both match the JWS algorithm: a key is never used under another algorithm.
 */
public class PqVerifierContext implements SignatureVerifierContext {

    private final PqAlgorithm algorithm;
    private final KeyWrapper key;

    public PqVerifierContext(PqAlgorithm algorithm, KeyWrapper key) throws VerificationException {
        if (key == null) {
            throw new VerificationException("Key not found");
        }
        if (!KeyType.AKP.equals(key.getType())) {
            throw new VerificationException("Key type is not AKP: " + key.getType());
        }
        if (key.getAlgorithm() != null && !algorithm.jose().equals(key.getAlgorithm())) {
            throw new VerificationException("Key algorithm " + key.getAlgorithm() + " does not match " + algorithm.jose());
        }
        if (!(key.getPublicKey() instanceof PublicKey)) {
            throw new VerificationException("Key has no public key");
        }
        this.algorithm = algorithm;
        this.key = key;
    }

    @Override
    public String getKid() {
        return key.getKid();
    }

    @Override
    public String getAlgorithm() {
        return algorithm.jose();
    }

    @Override
    public boolean verify(byte[] data, byte[] signature) throws VerificationException {
        try {
            return PqSignatures.verify(algorithm, (PublicKey) key.getPublicKey(), data, signature);
        } catch (Exception e) {
            throw new VerificationException("Signing verification failed", e);
        }
    }
}
