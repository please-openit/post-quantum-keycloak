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

    public static class SlhDsaSha2_128s extends PqClientSignatureVerifierProviderFactory {
        public SlhDsaSha2_128s() {
            super(PqAlgorithm.SLH_DSA_SHA2_128S);
        }
    }

    public static class SlhDsaShake128s extends PqClientSignatureVerifierProviderFactory {
        public SlhDsaShake128s() {
            super(PqAlgorithm.SLH_DSA_SHAKE_128S);
        }
    }

    public static class SlhDsaSha2_256s extends PqClientSignatureVerifierProviderFactory {
        public SlhDsaSha2_256s() {
            super(PqAlgorithm.SLH_DSA_SHA2_256S);
        }
    }

    public static class SlhDsaShake256s extends PqClientSignatureVerifierProviderFactory {
        public SlhDsaShake256s() {
            super(PqAlgorithm.SLH_DSA_SHAKE_256S);
        }
    }

    public static class SlhDsaShake256f extends PqClientSignatureVerifierProviderFactory {
        public SlhDsaShake256f() {
            super(PqAlgorithm.SLH_DSA_SHAKE_256F);
        }
    }

    public static class MlDsa44Es256 extends PqClientSignatureVerifierProviderFactory {
        public MlDsa44Es256() {
            super(PqAlgorithm.ML_DSA_44_ES256);
        }
    }

    public static class MlDsa65Es256 extends PqClientSignatureVerifierProviderFactory {
        public MlDsa65Es256() {
            super(PqAlgorithm.ML_DSA_65_ES256);
        }
    }

    public static class MlDsa65Es384 extends PqClientSignatureVerifierProviderFactory {
        public MlDsa65Es384() {
            super(PqAlgorithm.ML_DSA_65_ES384);
        }
    }

    public static class MlDsa87Es384 extends PqClientSignatureVerifierProviderFactory {
        public MlDsa87Es384() {
            super(PqAlgorithm.ML_DSA_87_ES384);
        }
    }

    public static class MlDsa44Ed25519 extends PqClientSignatureVerifierProviderFactory {
        public MlDsa44Ed25519() {
            super(PqAlgorithm.ML_DSA_44_ED25519);
        }
    }
}
