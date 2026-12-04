package it.pleaseopen.keycloak.pqc.keys;

import java.util.List;

import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import org.keycloak.keys.Attributes;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

final class MlDsaConfig {

    static final String ALGORITHM_KEY = "algorithm";
    static final String DEFAULT_ALGORITHM = PqAlgorithm.ML_DSA_87.jose();

    static final ProviderConfigProperty ALGORITHM_PROPERTY = new ProviderConfigProperty(ALGORITHM_KEY, "Algorithm",
            "ML-DSA parameter set (RFC 9964). ML-DSA-87 is NIST category 5.", ProviderConfigProperty.LIST_TYPE,
            DEFAULT_ALGORITHM, PqAlgorithm.ML_DSA_44.jose(), PqAlgorithm.ML_DSA_65.jose(), PqAlgorithm.ML_DSA_87.jose());

    private MlDsaConfig() {
    }

    static ProviderConfigurationBuilder base() {
        return ProviderConfigurationBuilder.create()
                .property(Attributes.PRIORITY_PROPERTY)
                .property(Attributes.ENABLED_PROPERTY)
                .property(Attributes.ACTIVE_PROPERTY);
    }

    static List<String> algorithms() {
        return PqAlgorithm.ofFamily(PqAlgorithm.Family.ML_DSA).stream().map(PqAlgorithm::jose).toList();
    }
}
