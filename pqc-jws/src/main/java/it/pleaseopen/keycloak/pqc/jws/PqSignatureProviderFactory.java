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

    public static class SlhDsaSha2_128s extends PqSignatureProviderFactory {
        public SlhDsaSha2_128s() {
            super(PqAlgorithm.SLH_DSA_SHA2_128S);
        }
    }

    public static class SlhDsaShake128s extends PqSignatureProviderFactory {
        public SlhDsaShake128s() {
            super(PqAlgorithm.SLH_DSA_SHAKE_128S);
        }
    }

    public static class SlhDsaSha2_256s extends PqSignatureProviderFactory {
        public SlhDsaSha2_256s() {
            super(PqAlgorithm.SLH_DSA_SHA2_256S);
        }
    }

    public static class SlhDsaShake256s extends PqSignatureProviderFactory {
        public SlhDsaShake256s() {
            super(PqAlgorithm.SLH_DSA_SHAKE_256S);
        }
    }

    public static class SlhDsaShake256f extends PqSignatureProviderFactory {
        public SlhDsaShake256f() {
            super(PqAlgorithm.SLH_DSA_SHAKE_256F);
        }
    }

    public static class MlDsa44Es256 extends PqSignatureProviderFactory {
        public MlDsa44Es256() {
            super(PqAlgorithm.ML_DSA_44_ES256);
        }
    }

    public static class MlDsa65Es256 extends PqSignatureProviderFactory {
        public MlDsa65Es256() {
            super(PqAlgorithm.ML_DSA_65_ES256);
        }
    }

    public static class MlDsa65Es384 extends PqSignatureProviderFactory {
        public MlDsa65Es384() {
            super(PqAlgorithm.ML_DSA_65_ES384);
        }
    }

    public static class MlDsa87Es384 extends PqSignatureProviderFactory {
        public MlDsa87Es384() {
            super(PqAlgorithm.ML_DSA_87_ES384);
        }
    }

    public static class MlDsa44Ed25519 extends PqSignatureProviderFactory {
        public MlDsa44Ed25519() {
            super(PqAlgorithm.ML_DSA_44_ED25519);
        }
    }
}
