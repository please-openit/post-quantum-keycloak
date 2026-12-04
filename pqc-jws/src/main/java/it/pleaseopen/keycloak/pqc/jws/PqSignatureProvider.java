package it.pleaseopen.keycloak.pqc.jws;

import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import org.keycloak.common.VerificationException;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureException;
import org.keycloak.crypto.SignatureProvider;
import org.keycloak.crypto.SignatureSignerContext;
import org.keycloak.crypto.SignatureVerifierContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;

public class PqSignatureProvider implements SignatureProvider {

    private final KeycloakSession session;
    private final PqAlgorithm algorithm;

    public PqSignatureProvider(KeycloakSession session, PqAlgorithm algorithm) {
        this.session = session;
        this.algorithm = algorithm;
    }

    @Override
    public SignatureSignerContext signer() throws SignatureException {
        RealmModel realm = session.getContext().getRealm();
        return new PqSignerContext(algorithm, session.keys().getActiveKey(realm, KeyUse.SIG, algorithm.jose()));
    }

    @Override
    public SignatureSignerContext signer(KeyWrapper key) throws SignatureException {
        return new PqSignerContext(algorithm, key);
    }

    @Override
    public SignatureVerifierContext verifier(String kid) throws VerificationException {
        RealmModel realm = session.getContext().getRealm();
        return new PqVerifierContext(algorithm, session.keys().getKey(realm, kid, KeyUse.SIG, algorithm.jose()));
    }

    @Override
    public SignatureVerifierContext verifier(KeyWrapper key) throws VerificationException {
        return new PqVerifierContext(algorithm, key);
    }

    @Override
    public boolean isAsymmetricAlgorithm() {
        return true;
    }
}
