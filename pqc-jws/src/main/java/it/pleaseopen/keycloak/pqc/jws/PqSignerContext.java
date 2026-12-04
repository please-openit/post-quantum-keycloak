package it.pleaseopen.keycloak.pqc.jws;

import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.List;

import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import it.pleaseopen.keycloak.pqc.common.PqKeys;
import it.pleaseopen.keycloak.pqc.common.PqSignatures;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureException;
import org.keycloak.crypto.SignatureSignerContext;

/** Signs with a realm key of a post-quantum algorithm. */
public class PqSignerContext implements SignatureSignerContext {

    private final PqAlgorithm algorithm;
    private final KeyWrapper key;

    public PqSignerContext(PqAlgorithm algorithm, KeyWrapper key) {
        if (key == null) {
            throw new SignatureException("Active key for " + algorithm.jose() + " not found");
        }
        if (!algorithm.jose().equals(key.getAlgorithm()) || !(key.getPrivateKey() instanceof PrivateKey pk)) {
            throw new SignatureException("Key " + key.getKid() + " is not a " + algorithm.jose() + " private key");
        }
        try {
            PqKeys.requireAlgorithm(pk, algorithm);
        } catch (Exception e) {
            throw new SignatureException(e.getMessage(), e);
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
    public String getHashAlgorithm() {
        return algorithm.tokenHashAlgorithm();
    }

    @Override
    public byte[] sign(byte[] data) throws SignatureException {
        try {
            return PqSignatures.sign(algorithm, (PrivateKey) key.getPrivateKey(), data);
        } catch (Exception e) {
            throw new SignatureException("Signing failed", e);
        }
    }

    @Override
    public List<X509Certificate> getCertificateChain() {
        if (key.getCertificateChain() != null && !key.getCertificateChain().isEmpty()) {
            return key.getCertificateChain();
        }
        return key.getCertificate() == null ? null : Collections.singletonList(key.getCertificate());
    }
}
