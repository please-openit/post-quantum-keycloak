package it.pleaseopen.keycloak.pqc.jws;

import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import org.keycloak.common.VerificationException;
import org.keycloak.crypto.ClientSignatureVerifierProvider;
import org.keycloak.crypto.ClientSignatureVerifierProviderFactory;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureVerifierContext;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.keys.loader.PublicKeyStorageManager;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;

/**
 * Verifies JWS sent by clients (private_key_jwt, signed request objects, …) against the client's JWKS / jwks_uri.
 * Unlike the built-in EdDSA verifier, a client key without "alg" is not silently bound to the JWS algorithm when the
 * key encoding says otherwise: {@link PqVerifierContext} checks the actual key algorithm.
 */
public abstract class PqClientSignatureVerifierProviderFactory implements ClientSignatureVerifierProviderFactory {

    private final PqAlgorithm algorithm;

    protected PqClientSignatureVerifierProviderFactory(PqAlgorithm algorithm) {
        this.algorithm = algorithm;
    }

    @Override
    public String getId() {
        return algorithm.jose();
    }

    @Override
    public ClientSignatureVerifierProvider create(KeycloakSession session) {
        return new ClientSignatureVerifierProvider() {
            @Override
            public SignatureVerifierContext verifier(ClientModel client, JWSInput input) throws VerificationException {
                KeyWrapper key = PublicKeyStorageManager.getClientPublicKeyWrapper(session, client, input);
                return new PqVerifierContext(algorithm, key);
            }

            @Override
            public String getAlgorithm() {
                return algorithm.jose();
            }

            @Override
            public boolean isAsymmetricAlgorithm() {
                return true;
            }
        };
    }

    public static class MlDsa44 extends PqClientSignatureVerifierProviderFactory {
        public MlDsa44() {
            super(PqAlgorithm.ML_DSA_44);
        }
    }

    public static class MlDsa65 extends PqClientSignatureVerifierProviderFactory {
        public MlDsa65() {
            super(PqAlgorithm.ML_DSA_65);
        }
    }

    public static class MlDsa87 extends PqClientSignatureVerifierProviderFactory {
        public MlDsa87() {
            super(PqAlgorithm.ML_DSA_87);
        }
    }
}
