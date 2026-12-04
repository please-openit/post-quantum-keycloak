package it.pleaseopen.keycloak.pqc.jws;

import java.util.Set;

import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import org.keycloak.crypto.SignatureProvider;
import org.keycloak.crypto.SignatureProviderFactory;
import org.keycloak.models.KeycloakSession;

/** One factory per JOSE algorithm: Keycloak resolves signature providers by id = "alg". */
public abstract class PqSignatureProviderFactory implements SignatureProviderFactory {

    /** RFC 9964 private member of AKP keys. */
    public static final Set<String> AKP_PRIVATE_JWK_CLAIMS = Set.of("priv");

    private final PqAlgorithm algorithm;

    protected PqSignatureProviderFactory(PqAlgorithm algorithm) {
        this.algorithm = algorithm;
    }

    @Override
    public String getId() {
        return algorithm.jose();
    }

    @Override
    public SignatureProvider create(KeycloakSession session) {
        return new PqSignatureProvider(session, algorithm);
    }

    @Override
    public Set<String> getJwkPrivateKeyClaims() {
        return AKP_PRIVATE_JWK_CLAIMS;
    }

    public static class MlDsa44 extends PqSignatureProviderFactory {
        public MlDsa44() {
            super(PqAlgorithm.ML_DSA_44);
        }
    }

    public static class MlDsa65 extends PqSignatureProviderFactory {
        public MlDsa65() {
            super(PqAlgorithm.ML_DSA_65);
        }
    }

    public static class MlDsa87 extends PqSignatureProviderFactory {
        public MlDsa87() {
            super(PqAlgorithm.ML_DSA_87);
        }
    }
}
