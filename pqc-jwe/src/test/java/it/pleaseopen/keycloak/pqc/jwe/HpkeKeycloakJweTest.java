package it.pleaseopen.keycloak.pqc.jwe;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.common.crypto.CryptoIntegration;
import org.keycloak.jose.jwe.JWE;
import org.keycloak.jose.jwe.JWEException;
import org.keycloak.jose.jwe.JWEHeader;
import org.keycloak.jose.jwe.alg.JWEAlgorithmProviderLocator;
import org.keycloak.jose.jwe.enc.AesCbcHmacShaJWEEncryptionProvider;
import org.keycloak.jose.jwe.enc.AesGcmJWEEncryptionProvider;
import org.keycloak.jose.jwe.enc.JWEEncryptionProvider;
import org.keycloak.util.TokenUtil;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import it.pleaseopen.keycloak.pqc.common.hpke.HpkeAlgorithm;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeJwe;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeKeys;

/** HPKE Key Encryption through Keycloak's own JWE classes (patch 0003: "ek" header, algorithm locator). */
class HpkeKeycloakJweTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @BeforeAll
    static void crypto() {
        CryptoIntegration.init(HpkeKeycloakJweTest.class.getClassLoader());
    }

    static Stream<Map<String, Object>> keVectors() throws Exception {
        try (InputStream in = HpkeKeycloakJweTest.class.getResourceAsStream("/jose-hpke-pq-pqt-02-vectors.json")) {
            List<Map<String, Object>> all = MAPPER.readValue(in, new TypeReference<>() { });
            return all.stream().filter(v -> ((String) v.get("alg")).endsWith("-KE"));
        }
    }

    private static JWEEncryptionProvider enc(String enc) {
        switch (enc) {
            case "A128GCM":
                return new AesGcmJWEEncryptionProvider(enc);
            case "A256GCM":
                return new AesGcmJWEEncryptionProvider(enc);
            default:
                return new AesCbcHmacShaJWEEncryptionProvider(enc);
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("keVectors")
    @SuppressWarnings("unchecked")
    void draftVectorsDecryptWithKeycloakJwe(Map<String, Object> v) throws Exception {
        Map<String, Object> jwk = (Map<String, Object>) v.get("jwk");
        HpkeAlgorithm alg = HpkeAlgorithm.fromJose((String) v.get("alg")).orElseThrow();
        HpkeKeys.HpkePrivateKey key = new HpkeKeys.HpkePrivateKey(alg, Base64.getUrlDecoder().decode((String) jwk.get("priv")));
        JWE jwe = new JWE();
        jwe.getKeyStorage().setDecryptionKey(key);
        // no provider passed: JWERegistry falls back to the ServiceLoader locator
        jwe.verifyAndDecodeJwe((String) v.get("compact"));
        assertTrue(new String(jwe.getContent(), StandardCharsets.UTF_8).startsWith("You can trust us"));
    }

    @ParameterizedTest
    @ValueSource(strings = { "A128GCM", "A256GCM", "A128CBC-HS256", "A256CBC-HS512" })
    void keycloakEncryptsEveryHpkeKeAlgorithm(String enc) throws Exception {
        for (HpkeAlgorithm alg : HpkeAlgorithm.keyEncryptionAlgorithms()) {
            HpkeKeys.HpkePrivateKey key = HpkeKeys.generate(alg, RANDOM);
            byte[] content = "{\"sub\":\"alice\"}".getBytes(StandardCharsets.UTF_8);
            String compact = TokenUtil.jweKeyEncryptionEncode(key.publicKey(), content, alg.jose(), enc, "kid-1",
                    new HpkeJweAlgorithmProvider(alg), enc(enc));
            JWEHeader header = MAPPER.readValue(Base64.getUrlDecoder().decode(compact.split("\\.")[0]), JWEHeader.class);
            assertEquals(alg.jose(), header.getRawAlgorithm());
            assertNotNull(header.getOtherClaimAsString("ek"), "ek in the protected header");
            assertArrayEquals(content, TokenUtil.jweKeyEncryptionVerifyAndDecode(key, compact));
            if (enc.endsWith("GCM")) {
                // the standalone implementation reads what Keycloak writes
                assertArrayEquals(content, HpkeJwe.decrypt(compact, key).plaintext());
            }
        }
    }

    @Test
    void keycloakDecryptsStandaloneOutput() throws Exception {
        HpkeKeys.HpkePrivateKey key = HpkeKeys.generate(HpkeAlgorithm.HPKE_9_KE, RANDOM);
        String compact = HpkeJwe.encrypt("hello".getBytes(StandardCharsets.UTF_8), key.publicKey(), null, "A256GCM", RANDOM);
        assertEquals("hello", new String(TokenUtil.jweKeyEncryptionVerifyAndDecode(key, compact), StandardCharsets.UTF_8));
    }

    @Test
    void wrongKeyOrMissingEkIsRefused() throws Exception {
        HpkeKeys.HpkePrivateKey key = HpkeKeys.generate(HpkeAlgorithm.HPKE_10_KE, RANDOM);
        String compact = TokenUtil.jweKeyEncryptionEncode(key.publicKey(), new byte[] { 1 }, "HPKE-10-KE", "A256GCM", null,
                new HpkeJweAlgorithmProvider(HpkeAlgorithm.HPKE_10_KE), enc("A256GCM"));
        // key of another HPKE algorithm
        assertThrows(JWEException.class, () -> TokenUtil.jweKeyEncryptionVerifyAndDecode(HpkeKeys.generate(HpkeAlgorithm.HPKE_13_KE, RANDOM), compact));
        // same algorithm, other key
        assertThrows(JWEException.class, () -> TokenUtil.jweKeyEncryptionVerifyAndDecode(HpkeKeys.generate(HpkeAlgorithm.HPKE_10_KE, RANDOM), compact));
        // "ek" removed from the header
        String[] p = compact.split("\\.");
        Map<String, Object> h = MAPPER.readValue(Base64.getUrlDecoder().decode(p[0]), new TypeReference<>() { });
        h.remove("ek");
        String noEk = Base64.getUrlEncoder().withoutPadding().encodeToString(MAPPER.writeValueAsBytes(h)) + "." + p[1] + "." + p[2] + "." + p[3] + "." + p[4];
        assertThrows(JWEException.class, () -> TokenUtil.jweKeyEncryptionVerifyAndDecode(key, noEk));
    }

    @Test
    void locatorOnlyReturnsKeyEncryptionAlgorithms() {
        assertNotNull(JWEAlgorithmProviderLocator.locate("HPKE-10-KE"));
        assertNull(JWEAlgorithmProviderLocator.locate("HPKE-10"));
        assertNull(JWEAlgorithmProviderLocator.locate("RSA-OAEP"));
        assertThrows(IllegalArgumentException.class, () -> new HpkeJweAlgorithmProvider(HpkeAlgorithm.HPKE_10));
    }

    @Test
    void factoriesUseJoseNames() {
        assertEquals("HPKE-10-KE", new HpkeCekManagementProviderFactory.Hpke10Ke().getId());
        assertEquals("HPKE-9-KE", new HpkeCekManagementProviderFactory.Hpke9Ke().getId());
        assertEquals("HPKE-X-FRODO976-AES-KE", new HpkeCekManagementProviderFactory.Frodo976AesKe().getId());
        assertEquals("HPKE-X-FRODO1344-SHAKE-KE", new HpkeCekManagementProviderFactory.Frodo1344ShakeKe().getId());
        assertNotNull(JWEAlgorithmProviderLocator.locate("HPKE-X-FRODO976-SHAKE-KE"));
    }
}
