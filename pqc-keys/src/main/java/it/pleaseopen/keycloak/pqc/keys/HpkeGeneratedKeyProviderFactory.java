package it.pleaseopen.keycloak.pqc.keys;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import org.jboss.logging.Logger;
import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.KeyStatus;
import org.keycloak.crypto.KeyType;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.jose.jwk.JWK;
import org.keycloak.jose.jwk.JWKBuilder;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.KeyProvider;
import org.keycloak.keys.KeyProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ConfigurationValidationHelper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.util.JWKSUtils;

import it.pleaseopen.keycloak.pqc.common.hpke.HpkeAlgorithm;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeKeys;

/**
 * Generates a realm encryption key for JWE HPKE Key Encryption (HPKE-8-KE ... HPKE-13-KE). The realm uses it to
 * decrypt request objects (and anything clients encrypt to the realm JWKS); the public key is published as an AKP
 * JWK with "use": "enc". Only the KEM seed (JWK "priv") is stored, in the undeclared config entry
 * {@value #PRIVATE_KEY}, never returned by the admin API.
 */
public class HpkeGeneratedKeyProviderFactory implements KeyProviderFactory<KeyProvider> {

    public static final String ID = "hpke-generated";
    static final String PRIVATE_KEY = "pqPrivateKey";
    static final String PRIVATE_KEY_ALGORITHM = "pqPrivateKeyAlgorithm";

    private static final Logger LOG = Logger.getLogger(HpkeGeneratedKeyProviderFactory.class);
    private static final SecureRandom RANDOM = new SecureRandom();

    static final List<String> ALGORITHMS = Arrays.stream(HpkeAlgorithm.keyEncryptionAlgorithms()).map(HpkeAlgorithm::jose).toList();

    private static final ProviderConfigProperty ALGORITHM_PROPERTY = new ProviderConfigProperty(PqKeyConfig.ALGORITHM_KEY,
            "Algorithm", "JWE HPKE algorithm (draft-ietf-jose-hpke-pq-pqt): HPKE-10-KE = ML-KEM-1024 + P-384 (default), "
                    + "HPKE-8-KE = ML-KEM-768 + P-256, HPKE-9-KE = X-Wing (ML-KEM-768 + X25519), HPKE-12-KE / HPKE-13-KE = ML-KEM-768 / 1024. "
                    + "HPKE-X-FRODO*-KE = FrodoKEM (plain LWE): experimental private identifiers, not interoperable, ~21-29 KB JWKS entries.",
            ProviderConfigProperty.LIST_TYPE, HpkeAlgorithm.DEFAULT.jose(), ALGORITHMS.toArray(new String[0]));

    private static final List<ProviderConfigProperty> CONFIG = PqKeyConfig.base().property(ALGORITHM_PROPERTY).build();

    static HpkeAlgorithm algorithm(ComponentModel model) {
        String name = model.get(PqKeyConfig.ALGORITHM_KEY, HpkeAlgorithm.DEFAULT.jose());
        return HpkeAlgorithm.fromJose(name).filter(HpkeAlgorithm::keyEncryption)
                .orElseThrow(() -> new ComponentValidationException("Unsupported HPKE algorithm " + name));
    }

    @Override
    public KeyProvider create(KeycloakSession session, ComponentModel model) {
        return new AbstractPqKeyProvider(model) {
            @Override
            protected KeyWrapper loadKey(ComponentModel m) {
                HpkeAlgorithm alg = algorithm(m);
                if (!alg.jose().equals(m.get(PRIVATE_KEY_ALGORITHM))) {
                    throw new IllegalStateException("Stored key does not belong to " + alg.jose());
                }
                byte[] seed = Base64.getDecoder().decode(m.get(PRIVATE_KEY));
                try {
                    return encryptionKey(m, new HpkeKeys.HpkePrivateKey(alg, seed));
                } finally {
                    Arrays.fill(seed, (byte) 0);
                }
            }
        };
    }

    static KeyWrapper encryptionKey(ComponentModel model, HpkeKeys.HpkePrivateKey privateKey) {
        HpkeKeys.HpkePublicKey publicKey = privateKey.publicKey();
        KeyWrapper key = new KeyWrapper();
        key.setProviderId(model.getId());
        key.setProviderPriority(model.get(Attributes.PRIORITY_KEY, 0L));
        key.setUse(KeyUse.ENC);
        key.setType(KeyType.AKP);
        key.setAlgorithm(privateKey.getAlgorithm());
        key.setStatus(KeyStatus.from(model.get(Attributes.ACTIVE_KEY, true), model.get(Attributes.ENABLED_KEY, true)));
        key.setPublicKey(publicKey);
        key.setPrivateKey(privateKey);
        JWK jwk = JWKBuilder.create().algorithm(privateKey.getAlgorithm()).akp(publicKey, KeyUse.ENC);
        key.setKid(JWKSUtils.computeThumbprint(jwk));
        return key;
    }

    @Override
    public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model) throws ComponentValidationException {
        ConfigurationValidationHelper.check(model)
                .checkLong(Attributes.PRIORITY_PROPERTY, false)
                .checkBoolean(Attributes.ENABLED_PROPERTY, false)
                .checkBoolean(Attributes.ACTIVE_PROPERTY, false)
                .checkList(ALGORITHM_PROPERTY, false);
        HpkeAlgorithm alg = algorithm(model);
        if (model.get(PRIVATE_KEY) == null || !alg.jose().equals(model.get(PRIVATE_KEY_ALGORITHM))) {
            HpkeKeys.HpkePrivateKey key = HpkeKeys.generate(alg, RANDOM);
            byte[] seed = key.seed();
            try {
                model.put(PRIVATE_KEY, Base64.getEncoder().encodeToString(seed));
                model.put(PRIVATE_KEY_ALGORITHM, alg.jose());
                model.put(PqKeyConfig.ALGORITHM_KEY, alg.jose());
            } finally {
                Arrays.fill(seed, (byte) 0);
                key.destroy();
            }
            LOG.debugf("Generated %s key for realm %s", alg.jose(), realm.getName());
        }
    }

    /** Lets Keycloak create a fallback key when asked for an HPKE encryption key the realm does not have. */
    @Override
    public boolean createFallbackKeys(KeycloakSession session, KeyUse keyUse, String algorithm) {
        if (keyUse != KeyUse.ENC || !ALGORITHMS.contains(algorithm)) {
            return false;
        }
        RealmModel realm = session.getContext().getRealm();
        ComponentModel generated = new ComponentModel();
        generated.setName("fallback-" + algorithm);
        generated.setParentId(realm.getId());
        generated.setProviderId(ID);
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
        return "Generates a post-quantum JWE encryption key (HPKE with ML-KEM or ML-KEM + ECDH hybrid KEMs, draft-ietf-jose-hpke-pq-pqt; FrodoKEM experimental)";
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
