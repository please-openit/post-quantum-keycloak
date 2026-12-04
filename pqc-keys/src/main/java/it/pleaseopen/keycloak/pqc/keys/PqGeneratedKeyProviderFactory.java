package it.pleaseopen.keycloak.pqc.keys;

import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import it.pleaseopen.keycloak.pqc.common.PqKeyMaterial;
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
 * Generates a post-quantum signing key for the realm. Only the JWK "priv" material is stored (component config
 * entry {@value #PRIVATE_KEY}, not a declared property, hence never returned by the admin API), with a self-signed
 * certificate used for x5c and SAML.
 */
public abstract class PqGeneratedKeyProviderFactory implements KeyProviderFactory<KeyProvider> {

    static final String PRIVATE_KEY = "pqPrivateKey";
    static final String PRIVATE_KEY_ALGORITHM = "pqPrivateKeyAlgorithm";

    private static final Logger LOG = Logger.getLogger(PqGeneratedKeyProviderFactory.class);
    private static final SecureRandom RANDOM = new SecureRandom();

    private final String id;
    private final PqAlgorithm.Family family;
    private final PqAlgorithm defaultAlgorithm;
    private final String helpText;
    private final ProviderConfigProperty algorithmProperty;
    private final List<ProviderConfigProperty> config;

    protected PqGeneratedKeyProviderFactory(String id, PqAlgorithm.Family family, PqAlgorithm defaultAlgorithm,
                                            String helpText, String algorithmHelp) {
        this.id = id;
        this.family = family;
        this.defaultAlgorithm = defaultAlgorithm;
        this.helpText = helpText;
        this.algorithmProperty = PqKeyConfig.algorithmProperty(family, defaultAlgorithm, algorithmHelp);
        this.config = PqKeyConfig.base().property(algorithmProperty).build();
    }

    @Override
    public KeyProvider create(KeycloakSession session, ComponentModel model) {
        return new AbstractPqKeyProvider(model) {
            @Override
            protected KeyWrapper loadKey(ComponentModel m) throws Exception {
                PqAlgorithm alg = PqKeyConfig.algorithm(m, family, defaultAlgorithm);
                if (!alg.jose().equals(m.get(PRIVATE_KEY_ALGORITHM))) {
                    throw new IllegalStateException("Stored key does not belong to " + alg.jose());
                }
                KeyPair kp = PqKeyMaterial.keyPair(alg, Base64.getDecoder().decode(m.get(PRIVATE_KEY)));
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
                .checkList(algorithmProperty, false);
        PqAlgorithm alg = PqKeyConfig.algorithm(model, family, defaultAlgorithm);
        if (model.get(PRIVATE_KEY) == null || !alg.jose().equals(model.get(PRIVATE_KEY_ALGORITHM))) {
            generate(realm, model, alg);
            LOG.debugf("Generated %s key for realm %s", alg.jose(), realm.getName());
        }
    }

    private static void generate(RealmModel realm, ComponentModel model, PqAlgorithm alg) {
        byte[] priv = null;
        try {
            priv = PqKeyMaterial.generate(alg, RANDOM);
            KeyPair kp = PqKeyMaterial.keyPair(alg, priv);
            model.put(PRIVATE_KEY, Base64.getEncoder().encodeToString(priv));
            model.put(PRIVATE_KEY_ALGORITHM, alg.jose());
            model.put(PqKeyConfig.ALGORITHM_KEY, alg.jose());
            model.put(Certificates.CERTIFICATE_KEY, Certificates.selfSigned(alg, kp, realm.getName()));
        } catch (Exception e) {
            throw new ComponentValidationException("Failed to generate " + alg.jose() + " key", e);
        } finally {
            if (priv != null) {
                Arrays.fill(priv, (byte) 0);
            }
        }
    }

    /** Lets Keycloak create a fallback key when a client or the realm asks for an algorithm of the family without one. */
    @Override
    public boolean createFallbackKeys(KeycloakSession session, KeyUse keyUse, String algorithm) {
        if (keyUse != KeyUse.SIG || !PqKeyConfig.algorithms(family).contains(algorithm)) {
            return false;
        }
        RealmModel realm = session.getContext().getRealm();
        ComponentModel generated = new ComponentModel();
        generated.setName("fallback-" + algorithm);
        generated.setParentId(realm.getId());
        generated.setProviderId(id);
        generated.setProviderType(KeyProvider.class.getName());
        MultivaluedHashMap<String, String> cfg = new MultivaluedHashMap<>();
        cfg.putSingle(Attributes.PRIORITY_KEY, "-100");
        cfg.putSingle(PqKeyConfig.ALGORITHM_KEY, algorithm);
        generated.setConfig(cfg);
        realm.addComponentModel(generated);
        return true;
    }

    @Override
    public String getHelpText() {
        return helpText;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return config;
    }

    @Override
    public String getId() {
        return id;
    }

    public static class MlDsa extends PqGeneratedKeyProviderFactory {
        public static final String ID = "ml-dsa-generated";

        public MlDsa() {
            super(ID, PqAlgorithm.Family.ML_DSA, PqAlgorithm.ML_DSA_87, "Generates an ML-DSA (FIPS 204, RFC 9964) signing key",
                    "ML-DSA parameter set (RFC 9964). ML-DSA-87 is NIST category 5.");
        }
    }

    public static class SlhDsa extends PqGeneratedKeyProviderFactory {
        public static final String ID = "slh-dsa-generated";

        public SlhDsa() {
            super(ID, PqAlgorithm.Family.SLH_DSA, PqAlgorithm.SLH_DSA_SHAKE_128S,
                    "Generates an SLH-DSA (FIPS 205) signing key: hash-based, independent of lattice assumptions",
                    "SLH-DSA parameter set. *-128s: draft-ietf-cose-sphincs-plus. *-256s/f: category 5, experimental identifiers.");
        }
    }

    public static class Composite extends PqGeneratedKeyProviderFactory {
        public static final String ID = "composite-generated";

        public Composite() {
            super(ID, PqAlgorithm.Family.COMPOSITE, PqAlgorithm.ML_DSA_87_ES384,
                    "Generates a composite ML-DSA + ECDSA/EdDSA signing key (draft-ietf-jose-pq-composite-sigs)",
                    "Composite algorithm. ML-DSA-87-ES384 is the project default (category 5 + P-384).");
        }
    }
}
