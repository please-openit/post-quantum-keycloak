package it.pleaseopen.keycloak.pqc.keys;

import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.List;

import it.pleaseopen.keycloak.pqc.common.AkpJwk;
import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.Attributes;
import org.keycloak.keys.KeyProvider;
import org.keycloak.keys.KeyProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.provider.ConfigurationValidationHelper;
import org.keycloak.provider.ProviderConfigProperty;

/**
 * Imports an existing post-quantum key given as a private AKP JWK. The JWK is a secret property (masked by the admin
 * API); an optional certificate must carry the same public key, otherwise a self-signed one is generated.
 */
public abstract class PqImportedKeyProviderFactory implements KeyProviderFactory<KeyProvider> {

    static final String PRIVATE_JWK_KEY = "privateJwk";

    private static final ProviderConfigProperty CERTIFICATE_PROPERTY = new ProviderConfigProperty(Certificates.CERTIFICATE_KEY,
            "X509 Certificate", "Optional PEM certificate for the key; a self-signed one is generated otherwise",
            ProviderConfigProperty.TEXT_TYPE, null);

    private final String id;
    private final PqAlgorithm.Family family;
    private final String helpText;
    private final ProviderConfigProperty privateJwkProperty;
    private final List<ProviderConfigProperty> config;

    protected PqImportedKeyProviderFactory(String id, PqAlgorithm.Family family, String helpText, String jwkHelp) {
        this.id = id;
        this.family = family;
        this.helpText = helpText;
        this.privateJwkProperty = new ProviderConfigProperty(PRIVATE_JWK_KEY, "Private JWK", jwkHelp,
                ProviderConfigProperty.TEXT_TYPE, null, true);
        this.config = PqKeyConfig.base().property(privateJwkProperty).property(CERTIFICATE_PROPERTY).build();
    }

    private AkpJwk parse(String json) throws Exception {
        AkpJwk jwk = AkpJwk.parse(json);
        if (jwk.algorithm().family() != family) {
            throw new IllegalArgumentException(jwk.algorithm().jose() + " is not a " + family.keyAlgorithm() + " algorithm");
        }
        return jwk;
    }

    @Override
    public KeyProvider create(KeycloakSession session, ComponentModel model) {
        return new AbstractPqKeyProvider(model) {
            @Override
            protected KeyWrapper loadKey(ComponentModel m) throws Exception {
                AkpJwk jwk = parse(m.get(PRIVATE_JWK_KEY));
                return PqKeyWrappers.signingKey(m, jwk.algorithm(), jwk.keyPair(), Certificates.parse(m.get(Certificates.CERTIFICATE_KEY)));
            }
        };
    }

    @Override
    public void validateConfiguration(KeycloakSession session, RealmModel realm, ComponentModel model) throws ComponentValidationException {
        ConfigurationValidationHelper.check(model)
                .checkLong(Attributes.PRIORITY_PROPERTY, false)
                .checkBoolean(Attributes.ENABLED_PROPERTY, false)
                .checkBoolean(Attributes.ACTIVE_PROPERTY, false)
                .checkSingle(privateJwkProperty, true);
        KeyPair kp;
        PqAlgorithm alg;
        try {
            AkpJwk jwk = parse(model.get(PRIVATE_JWK_KEY));
            alg = jwk.algorithm();
            kp = jwk.keyPair();
        } catch (Exception e) {
            throw new ComponentValidationException("Invalid private JWK: " + e.getMessage(), e);
        }
        X509Certificate cert;
        try {
            cert = Certificates.parse(model.get(Certificates.CERTIFICATE_KEY));
        } catch (Exception e) {
            throw new ComponentValidationException("Invalid certificate", e);
        }
        if (cert == null) {
            model.put(Certificates.CERTIFICATE_KEY, Certificates.selfSigned(alg, kp, realm.getName()));
        } else {
            Certificates.requireMatchingKey(cert, kp);
        }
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

    public static class MlDsa extends PqImportedKeyProviderFactory {
        public static final String ID = "ml-dsa-imported";

        public MlDsa() {
            super(ID, PqAlgorithm.Family.ML_DSA, "Imports an ML-DSA (RFC 9964) signing key from a private AKP JWK",
                    "Private AKP JWK (RFC 9964) with 'alg' ML-DSA-44/65/87 and 'priv' (32-byte seed)");
        }
    }

    public static class SlhDsa extends PqImportedKeyProviderFactory {
        public static final String ID = "slh-dsa-imported";

        public SlhDsa() {
            super(ID, PqAlgorithm.Family.SLH_DSA, "Imports an SLH-DSA signing key from a private AKP JWK",
                    "Private AKP JWK (draft-ietf-cose-sphincs-plus) with an SLH-DSA 'alg' and 'priv' = SK.seed||SK.prf||PK.seed||PK.root");
        }
    }

    public static class Composite extends PqImportedKeyProviderFactory {
        public static final String ID = "composite-imported";

        public Composite() {
            super(ID, PqAlgorithm.Family.COMPOSITE, "Imports a composite ML-DSA signing key from a private AKP JWK",
                    "Private AKP JWK (draft-ietf-jose-pq-composite-sigs) with 'priv' = ML-DSA seed || ECPrivateKey (RFC 5915) or Ed25519 seed");
        }
    }
}
