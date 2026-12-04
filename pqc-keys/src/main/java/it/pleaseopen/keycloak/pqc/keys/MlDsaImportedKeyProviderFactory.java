package it.pleaseopen.keycloak.pqc.keys;

import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.util.List;

import it.pleaseopen.keycloak.pqc.common.AkpJwk;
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
 * Imports an existing ML-DSA key given as a private AKP JWK (RFC 9964: {@code priv} = seed). The JWK is a secret
 * property (masked by the admin API); an optional certificate must carry the same public key, otherwise a
 * self-signed one is generated.
 */
public class MlDsaImportedKeyProviderFactory implements KeyProviderFactory<KeyProvider> {

    public static final String ID = "ml-dsa-imported";
    static final String PRIVATE_JWK_KEY = "privateJwk";

    private static final ProviderConfigProperty PRIVATE_JWK_PROPERTY = new ProviderConfigProperty(PRIVATE_JWK_KEY,
            "Private JWK", "Private AKP JWK (RFC 9964) with 'alg' ML-DSA-44/65/87 and 'priv' (32-byte seed)",
            ProviderConfigProperty.TEXT_TYPE, null, true);
    private static final ProviderConfigProperty CERTIFICATE_PROPERTY = new ProviderConfigProperty(Certificates.CERTIFICATE_KEY,
            "X509 Certificate", "Optional PEM certificate for the key; a self-signed one is generated otherwise",
            ProviderConfigProperty.TEXT_TYPE, null);
    private static final List<ProviderConfigProperty> CONFIG = MlDsaConfig.base()
            .property(PRIVATE_JWK_PROPERTY).property(CERTIFICATE_PROPERTY).build();

    @Override
    public KeyProvider create(KeycloakSession session, ComponentModel model) {
        return new AbstractPqKeyProvider(model) {
            @Override
            protected KeyWrapper loadKey(ComponentModel m) throws Exception {
                AkpJwk jwk = AkpJwk.parse(m.get(PRIVATE_JWK_KEY));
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
                .checkSingle(PRIVATE_JWK_PROPERTY, true);
        KeyPair kp;
        try {
            kp = AkpJwk.parse(model.get(PRIVATE_JWK_KEY)).keyPair();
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
            model.put(Certificates.CERTIFICATE_KEY, Certificates.selfSigned(kp, realm.getName()));
        } else {
            Certificates.requireMatchingKey(cert, kp);
        }
    }

    @Override
    public String getHelpText() {
        return "Imports an ML-DSA (RFC 9964) signing key from a private AKP JWK";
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
