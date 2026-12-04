package it.pleaseopen.keycloak.pqc.keys;

import java.util.List;

import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.keys.Attributes;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;

/** Configuration shared by the post-quantum key providers of one algorithm family. */
final class PqKeyConfig {

    static final String ALGORITHM_KEY = "algorithm";

    private PqKeyConfig() {
    }

    static List<String> algorithms(PqAlgorithm.Family family) {
        return PqAlgorithm.ofFamily(family).stream().map(PqAlgorithm::jose).toList();
    }

    static ProviderConfigProperty algorithmProperty(PqAlgorithm.Family family, PqAlgorithm defaultAlgorithm, String help) {
        return new ProviderConfigProperty(ALGORITHM_KEY, "Algorithm", help, ProviderConfigProperty.LIST_TYPE,
                defaultAlgorithm.jose(), algorithms(family).toArray(new String[0]));
    }

    static ProviderConfigurationBuilder base() {
        return ProviderConfigurationBuilder.create()
                .property(Attributes.PRIORITY_PROPERTY)
                .property(Attributes.ENABLED_PROPERTY)
                .property(Attributes.ACTIVE_PROPERTY);
    }

    static PqAlgorithm algorithm(ComponentModel model, PqAlgorithm.Family family, PqAlgorithm defaultAlgorithm) {
        String name = model.get(ALGORITHM_KEY, defaultAlgorithm.jose());
        return PqAlgorithm.fromJose(name)
                .filter(a -> a.family() == family)
                .orElseThrow(() -> new ComponentValidationException("Unsupported " + family.keyAlgorithm() + " algorithm " + name));
    }
}
