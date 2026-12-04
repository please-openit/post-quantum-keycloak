package it.pleaseopen.keycloak.pqc.keys;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.util.List;
import java.util.UUID;

import it.pleaseopen.keycloak.pqc.common.AkpJwk;
import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import it.pleaseopen.keycloak.pqc.common.PqKeys;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.keycloak.common.crypto.CryptoIntegration;
import org.keycloak.common.util.MultivaluedHashMap;
import org.keycloak.component.ComponentModel;
import org.keycloak.component.ComponentValidationException;
import org.keycloak.crypto.KeyStatus;
import org.keycloak.crypto.KeyType;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.models.RealmModel;

class PqKeyProviderTest {

    private static final RealmModel REALM = (RealmModel) Proxy.newProxyInstance(PqKeyProviderTest.class.getClassLoader(),
            new Class<?>[] { RealmModel.class }, (p, m, a) -> m.getName().equals("getName") ? "test-realm" : null);

    @BeforeAll
    static void crypto() {
        CryptoIntegration.init(PqKeyProviderTest.class.getClassLoader());
    }

    private static ComponentModel model(String providerId) {
        ComponentModel m = new ComponentModel();
        m.setId(UUID.randomUUID().toString());
        m.setName(providerId);
        m.setProviderId(providerId);
        m.setConfig(new MultivaluedHashMap<>());
        return m;
    }

    private static KeyWrapper load(org.keycloak.keys.KeyProviderFactory<?> factory, ComponentModel m) {
        List<KeyWrapper> keys = factory.create(null, m).getKeysStream().toList();
        assertEquals(1, keys.size());
        return keys.get(0);
    }

    @Test
    void generatedDefaultsToMlDsa87WithSelfSignedCertificate() throws Exception {
        PqGeneratedKeyProviderFactory f = new PqGeneratedKeyProviderFactory.MlDsa();
        ComponentModel m = model(f.getId());
        f.validateConfiguration(null, REALM, m);
        KeyWrapper k = load(f, m);
        assertEquals("ML-DSA-87", k.getAlgorithm());
        assertEquals(KeyType.AKP, k.getType());
        assertEquals(KeyUse.SIG, k.getUse());
        assertEquals(KeyStatus.ACTIVE, k.getStatus());
        assertEquals(PqAlgorithm.ML_DSA_87, PqKeys.algorithmOf((java.security.Key) k.getPrivateKey()).orElseThrow());
        assertNotNull(k.getCertificate());
        assertEquals(k.getPublicKey(), k.getCertificate().getPublicKey());
        k.getCertificate().verify(k.getCertificate().getPublicKey());
        assertEquals(43, k.getKid().length(), "kid is a base64url SHA-256 thumbprint");
    }

    @Test
    void generatedKeyIsStableAndRegeneratedOnAlgorithmChange() throws Exception {
        PqGeneratedKeyProviderFactory f = new PqGeneratedKeyProviderFactory.MlDsa();
        ComponentModel m = model(f.getId());
        m.put("algorithm", "ML-DSA-44");
        f.validateConfiguration(null, REALM, m);
        String seed = m.get(PqGeneratedKeyProviderFactory.PRIVATE_KEY);
        f.validateConfiguration(null, REALM, m);
        assertEquals(seed, m.get(PqGeneratedKeyProviderFactory.PRIVATE_KEY));
        m.put("algorithm", "ML-DSA-65");
        f.validateConfiguration(null, REALM, m);
        assertNotEquals(seed, m.get(PqGeneratedKeyProviderFactory.PRIVATE_KEY));
        m.removeNote(KeyWrapper.class.getName());
        assertEquals("ML-DSA-65", load(f, m).getAlgorithm());
    }

    @Test
    void generatedRejectsUnknownAlgorithm() {
        PqGeneratedKeyProviderFactory f = new PqGeneratedKeyProviderFactory.MlDsa();
        ComponentModel m = model(f.getId());
        m.put("algorithm", "RS256");
        assertThrows(ComponentValidationException.class, () -> f.validateConfiguration(null, REALM, m));
    }

    @Test
    void seedIsNotADeclaredPropertySoTheAdminApiStripsIt() {
        assertTrue(new PqGeneratedKeyProviderFactory.MlDsa().getConfigProperties().stream()
                .noneMatch(p -> p.getName().equals(PqGeneratedKeyProviderFactory.PRIVATE_KEY)));
        assertTrue(new PqImportedKeyProviderFactory.MlDsa().getConfigProperties().stream()
                .filter(p -> p.getName().equals(PqImportedKeyProviderFactory.PRIVATE_JWK_KEY)).allMatch(p -> p.isSecret()));
    }

    @Test
    void importedJwkKeepsKidAndPublicKey() throws Exception {
        AkpJwk jwk = AkpJwk.of(PqAlgorithm.ML_DSA_65, new byte[32]);
        PqImportedKeyProviderFactory f = new PqImportedKeyProviderFactory.MlDsa();
        ComponentModel m = model(f.getId());
        m.put(PqImportedKeyProviderFactory.PRIVATE_JWK_KEY, jwk.toJson());
        f.validateConfiguration(null, REALM, m);
        KeyWrapper k = load(f, m);
        assertEquals("ML-DSA-65", k.getAlgorithm());
        assertEquals(jwk.keyPair().getPublic(), k.getPublicKey());
        assertNotNull(k.getCertificate());
    }

    @Test
    void importedRejectsForeignCertificateAndBadJwk() throws Exception {
        PqImportedKeyProviderFactory f = new PqImportedKeyProviderFactory.MlDsa();
        ComponentModel other = model(f.getId());
        other.put(PqImportedKeyProviderFactory.PRIVATE_JWK_KEY, AkpJwk.of(PqAlgorithm.ML_DSA_44, new byte[32]).toJson());
        f.validateConfiguration(null, REALM, other);

        ComponentModel m = model(f.getId());
        byte[] seed = new byte[32];
        seed[0] = 1;
        m.put(PqImportedKeyProviderFactory.PRIVATE_JWK_KEY, AkpJwk.of(PqAlgorithm.ML_DSA_44, seed).toJson());
        m.put(Certificates.CERTIFICATE_KEY, other.get(Certificates.CERTIFICATE_KEY));
        assertThrows(ComponentValidationException.class, () -> f.validateConfiguration(null, REALM, m));

        ComponentModel bad = model(f.getId());
        bad.put(PqImportedKeyProviderFactory.PRIVATE_JWK_KEY, "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"priv\":\"AAAA\"}");
        assertThrows(ComponentValidationException.class, () -> f.validateConfiguration(null, REALM, bad));
    }

    @Test
    void unloadableKeyIsNotPublished() {
        PqImportedKeyProviderFactory f = new PqImportedKeyProviderFactory.MlDsa();
        ComponentModel m = model(f.getId());
        m.put(PqImportedKeyProviderFactory.PRIVATE_JWK_KEY, "garbage");
        assertEquals(0, f.create(null, m).getKeysStream().count());
    }

    @Test
    void slhDsaGeneratedAndImported() throws Exception {
        PqGeneratedKeyProviderFactory g = new PqGeneratedKeyProviderFactory.SlhDsa();
        ComponentModel m = model(g.getId());
        f(g, m);
        KeyWrapper k = load(g, m);
        assertEquals("SLH-DSA-SHAKE-128s", k.getAlgorithm());
        assertEquals(PqAlgorithm.SLH_DSA_SHAKE_128S, PqKeys.algorithmOf((java.security.Key) k.getPublicKey()).orElseThrow());
        k.getCertificate().verify(k.getCertificate().getPublicKey());

        PqImportedKeyProviderFactory imp = new PqImportedKeyProviderFactory.SlhDsa();
        ComponentModel i = model(imp.getId());
        i.put(PqImportedKeyProviderFactory.PRIVATE_JWK_KEY, AkpJwk.of(PqAlgorithm.SLH_DSA_SHA2_128S,
                it.pleaseopen.keycloak.pqc.common.PqKeyMaterial.generate(PqAlgorithm.SLH_DSA_SHA2_128S, new java.security.SecureRandom())).toJson());
        imp.validateConfiguration(null, REALM, i);
        assertEquals("SLH-DSA-SHA2-128s", load(imp, i).getAlgorithm());
    }

    @Test
    void importedProviderRefusesAnotherFamily() throws Exception {
        PqImportedKeyProviderFactory imp = new PqImportedKeyProviderFactory.SlhDsa();
        ComponentModel i = model(imp.getId());
        i.put(PqImportedKeyProviderFactory.PRIVATE_JWK_KEY, AkpJwk.of(PqAlgorithm.ML_DSA_44, new byte[32]).toJson());
        assertThrows(ComponentValidationException.class, () -> imp.validateConfiguration(null, REALM, i));
    }

    private static void f(PqGeneratedKeyProviderFactory g, ComponentModel m) {
        g.validateConfiguration(null, REALM, m);
    }

    @Test
    void compositeGeneratedDefaultsToMlDsa87Es384() throws Exception {
        PqGeneratedKeyProviderFactory g = new PqGeneratedKeyProviderFactory.Composite();
        ComponentModel m = model(g.getId());
        g.validateConfiguration(null, REALM, m);
        KeyWrapper k = load(g, m);
        assertEquals("ML-DSA-87-ES384", k.getAlgorithm());
        assertEquals(KeyType.AKP, k.getType());
        assertEquals(PqAlgorithm.ML_DSA_87_ES384, PqKeys.algorithmOf((java.security.Key) k.getPublicKey()).orElseThrow());
        k.getCertificate().verify(k.getCertificate().getPublicKey());
    }
}
