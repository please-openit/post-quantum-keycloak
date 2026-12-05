package it.pleaseopen.keycloak.pqc.keys;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.keycloak.common.crypto.CryptoIntegration;
import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.KeyType;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.jose.jwk.JWK;
import org.keycloak.models.RealmModel;
import org.keycloak.protocol.oidc.utils.JWKSServerUtils;
import org.keycloak.util.JWKSUtils;

import it.pleaseopen.keycloak.pqc.common.hpke.HpkeKeys;

class HpkeKeyProviderTest {

    private static final RealmModel REALM = (RealmModel) Proxy.newProxyInstance(HpkeKeyProviderTest.class.getClassLoader(),
            new Class<?>[] { RealmModel.class }, (p, m, a) -> m.getName().equals("getName") ? "test-realm" : null);

    @BeforeAll
    static void crypto() {
        CryptoIntegration.init(HpkeKeyProviderTest.class.getClassLoader());
    }

    private static ComponentModel model() {
        ComponentModel m = new ComponentModel();
        m.setId(UUID.randomUUID().toString());
        m.setName("hpke");
        m.setProviderId(HpkeGeneratedKeyProviderFactory.ID);
        m.setConfig(new MultivaluedHashMap<>());
        return m;
    }

    private static KeyWrapper load(ComponentModel m) {
        List<KeyWrapper> keys = new HpkeGeneratedKeyProviderFactory().create(null, m).getKeysStream().toList();
        assertEquals(1, keys.size());
        return keys.get(0);
    }

    @Test
    void generatedDefaultsToHpke10KeAndIsPublishedAsEncryptionAkpJwk() {
        ComponentModel m = model();
        new HpkeGeneratedKeyProviderFactory().validateConfiguration(null, REALM, m);
        KeyWrapper k = load(m);
        assertEquals("HPKE-10-KE", k.getAlgorithm());
        assertEquals(KeyUse.ENC, k.getUse());
        assertEquals(KeyType.AKP, k.getType());
        assertInstanceOf(HpkeKeys.HpkePrivateKey.class, k.getPrivateKey());
        JWK jwk = JWKSServerUtils.toJwk(k);
        assertEquals("AKP", jwk.getKeyType());
        assertEquals("enc", jwk.getPublicKeyUse());
        assertEquals("HPKE-10-KE", jwk.getAlgorithm());
        assertEquals(k.getKid(), JWKSUtils.computeThumbprint(jwk));
        assertFalse(jwk.getOtherClaims().containsKey("priv"));
    }

    @Test
    void keyIsStableAndRegeneratedOnAlgorithmChange() {
        HpkeGeneratedKeyProviderFactory f = new HpkeGeneratedKeyProviderFactory();
        ComponentModel m = model();
        f.validateConfiguration(null, REALM, m);
        String kid = load(m).getKid();
        f.validateConfiguration(null, REALM, m);
        assertEquals(kid, load(m).getKid());
        m.put("algorithm", "HPKE-9-KE");
        m.removeNote(KeyWrapper.class.getName());
        f.validateConfiguration(null, REALM, m);
        KeyWrapper k = load(m);
        assertEquals("HPKE-9-KE", k.getAlgorithm());
        assertNotEquals(kid, k.getKid());
    }

    @Test
    void integratedModeAndUnknownAlgorithmsAreRejected() {
        HpkeGeneratedKeyProviderFactory f = new HpkeGeneratedKeyProviderFactory();
        for (String alg : List.of("HPKE-10", "RSA-OAEP", "HPKE-11-KE")) {
            ComponentModel m = model();
            m.put("algorithm", alg);
            assertThrows(ComponentValidationException.class, () -> f.validateConfiguration(null, REALM, m), alg);
        }
    }

    @Test
    void frodoKemKeyFitsTheComponentConfigColumnAndIsRegeneratedFromTheSeed() {
        HpkeGeneratedKeyProviderFactory f = new HpkeGeneratedKeyProviderFactory();
        ComponentModel m = model();
        m.put("algorithm", "HPKE-X-FRODO1344-SHAKE-KE");
        f.validateConfiguration(null, REALM, m);
        // COMPONENT_CONFIG.VALUE is NVARCHAR(2000): a 43 KB FrodoKEM private key would not fit, its seed does
        m.getConfig().forEach((k, v) -> v.forEach(x -> assertTrue(x.length() < 2000, k)));
        KeyWrapper k = load(m);
        assertEquals("HPKE-X-FRODO1344-SHAKE-KE", k.getAlgorithm());
        assertEquals(21520, k.getPublicKey().getEncoded().length);
        String kid = k.getKid();
        m.removeNote(KeyWrapper.class.getName());
        assertEquals(kid, load(m).getKid(), "same key pair after a reload from the stored seed");
    }
}
