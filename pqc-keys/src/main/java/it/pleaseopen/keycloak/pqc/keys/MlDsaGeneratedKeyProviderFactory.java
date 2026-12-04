package it.pleaseopen.keycloak.pqc.keys;

import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;

import it.pleaseopen.keycloak.pqc.common.MlDsaKeys;
import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import org.jboss.logging.Logger;
import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.KeyProvider;
import org.keycloak.keys.KeyProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ConfigurationValidationHelper;
import org.keycloak.provider.ProviderConfigProperty;

/**
 * Generates an ML-DSA key (RFC 9964) for the realm. Only the 32-byte seed is stored (component config entry
 * {@value #SEED_KEY}, never returned by the admin API since it is not a declared property), with a self-signed
 * certificate used for x5c and SAML.
 */
public class MlDsaGeneratedKeyProviderFactory implements KeyProviderFactory<KeyProvider> {

    public static final String ID = "ml-dsa-generated";
    static final String SEED_KEY = "mlDsaSeed";
    static final String SEED_ALGORITHM_KEY = "mlDsaSeedAlgorithm";

    private static final Logger LOG = Logger.getLogger(MlDsaGeneratedKeyProviderFactory.class);
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final List<ProviderConfigProperty> CONFIG = MlDsaConfig.base().property(MlDsaConfig.ALGORITHM_PROPERTY).build();

    @Override
    public KeyProvider create(KeycloakSession session, ComponentModel model) {
        return new AbstractPqKeyProvider(model) {
            @Override
            protected KeyWrapper loadKey(ComponentModel m) throws Exception {
                PqAlgorithm alg = algorithm(m);
                KeyPair kp = MlDsaKeys.fromSeed(alg, Base64.getDecoder().decode(m.get(SEED_KEY)));
                return PqKeyWrappers.signingKey(m, alg, kp, Certificates.parse(m.get(Certificates.CERTIFICATE_KEY)));
            }
        };
    }

    @Override
    public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model) throws ComponentValidationException {
        ConfigurationValidationHelper.check(model)
                .checkLong(Attributes.PRIORITY_PROPERTY, false)
                .checkBoolean(Attributes.ENABLED_PROPERTY, false)
                .checkBoolean(Attributes.ACTIVE_PROPERTY, false)
                .checkList(MlDsaConfig.ALGORITHM_PROPERTY, false);
        PqAlgorithm alg = algorithm(model);
        if (model.get(SEED_KEY) == null || !alg.jose().equals(model.get(SEED_ALGORITHM_KEY))) {
            generate(realm, model, alg);
            LOG.debugf("Generated %s key for realm %s", alg.jose(), realm.getName());
        }
    }

    private static void generate(RealmModel realm, ComponentModel model, PqAlgorithm alg) {
        try {
            byte[] seed = MlDsaKeys.generateSeed(RANDOM);
            KeyPair kp = MlDsaKeys.fromSeed(alg, seed);
            model.put(SEED_KEY, Base64.getEncoder().encodeToString(seed));
            model.put(SEED_ALGORITHM_KEY, alg.jose());
            model.put(MlDsaConfig.ALGORITHM_KEY, alg.jose());
            model.put(Certificates.CERTIFICATE_KEY, Certificates.selfSigned(kp, realm.getName()));
            java.util.Arrays.fill(seed, (byte) 0);
        } catch (Exception e) {
            throw new ComponentValidationException("Failed to generate " + alg.jose() + " key", e);
        }
    }

    static PqAlgorithm algorithm(ComponentModel model) {
        String name = model.get(MlDsaConfig.ALGORITHM_KEY, MlDsaConfig.DEFAULT_ALGORITHM);
        return PqAlgorithm.fromJose(name)
                .filter(a -> a.family() == PqAlgorithm.Family.ML_DSA)
                .orElseThrow(() -> new ComponentValidationException("Unsupported ML-DSA algorithm " + name));
    }

    /** Lets Keycloak create a fallback key when a client or the realm asks for an ML-DSA algorithm without one. */
    @Override
    public boolean createFallbackKeys(KeycloakSession session, KeyUse keyUse, String algorithm) {
        if (keyUse != KeyUse.SIG || !MlDsaConfig.algorithms().contains(algorithm)) {
            return false;
        }
        RealmModel realm = session.getContext().getRealm();
        ComponentModel generated = new ComponentModel();
        generated.setName("fallback-" + algorithm);
        generated.setParentId(realm.getId());
        generated.setProviderId(ID);
        generated.setProviderType(KeyProvider.class.getName());
        MultivaluedHashMap<String, String> config = new MultivaluedHashMap<>();
        config.putSingle(Attributes.PRIORITY_KEY, "-100");
        config.putSingle(MlDsaConfig.ALGORITHM_KEY, algorithm);
        generated.setConfig(config);
        realm.addComponentModel(generated);
        return true;
    }

    @Override
    public String getHelpText() {
        return "Generates an ML-DSA (FIPS 204, RFC 9964) signing key";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG;
    }

    @Override
    public String getId() {
        return ID;
    }
}
