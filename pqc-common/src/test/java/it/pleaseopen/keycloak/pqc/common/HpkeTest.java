package it.pleaseopen.keycloak.pqc.common;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

import it.pleaseopen.keycloak.pqc.common.hpke.Hpke;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeAkpKeyCodec;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeAlgorithm;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeJwe;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeKem;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeKeys;

/**
 * HPKE (one-stage SHAKE KDF, ML-KEM / hybrid / X-Wing KEMs) and JWE HPKE, checked against the test vectors of
 * draft-ietf-hpke-pq-05 (hpkewg/hpke-pq test-vectors.json) and draft-ietf-jose-hpke-pq-pqt-02
 * (examples/jose-vectors.json).
 */
class HpkeTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final HexFormat HEX = HexFormat.of();
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Decoder B64 = Base64.getUrlDecoder();

    static List<Map<String, Object>> load(String name) throws Exception {
        try (InputStream in = HpkeTest.class.getResourceAsStream("/" + name)) {
            return MAPPER.readValue(in, new TypeReference<>() { });
        }
    }

    static Stream<Map<String, Object>> hpkeVectors() throws Exception {
        return load("hpke-pq-05-vectors.json").stream();
    }

    static Stream<Map<String, Object>> joseVectors() throws Exception {
        return load("jose-hpke-pq-pqt-02-vectors.json").stream();
    }

    private static byte[] hex(Map<String, Object> v, String k) {
        return HEX.parseHex((String) v.get(k));
    }

    @ParameterizedTest(name = "kem {0}")
    @MethodSource("hpkeVectors")
    @SuppressWarnings("unchecked")
    void hpkePqVectors(Map<String, Object> v) throws Exception {
        HpkeKem kem = HpkeKem.byId((Integer) v.get("kem_id"));
        // KEM layer: DeriveKeyPair, public key from the seed, decapsulation (any KDF / AEAD)
        assertArrayEquals(hex(v, "skRm"), Hpke.deriveKeyPairSeed(kem, hex(v, "ikmR")), "skRm");
        assertArrayEquals(hex(v, "pkRm"), kem.publicKey(hex(v, "skRm")), "pkRm");
        byte[] ss = kem.decapsulate(hex(v, "enc"), hex(v, "skRm"));
        assertArrayEquals(hex(v, "shared_secret"), ss, "shared_secret");

        int kdf = (Integer) v.get("kdf_id");
        int aead = (Integer) v.get("aead_id");
        if ((kdf != 0x10 && kdf != 0x11) || (aead != 1 && aead != 2)) {
            return; // two-stage HKDF or ChaCha20-Poly1305: not used by JOSE HPKE-pq
        }
        Hpke hpke = new Hpke(kem, Hpke.Kdf.byId(kdf), Hpke.Aead.byId(aead));
        Hpke.Context ctx = hpke.keySchedule(ss, hex(v, "info"));
        assertArrayEquals(hex(v, "key"), ctx.key(), "key");
        assertArrayEquals(hex(v, "base_nonce"), ctx.baseNonce(), "base_nonce");
        assertArrayEquals(hex(v, "exporter_secret"), ctx.exporterSecret(), "exporter_secret");
        List<Map<String, Object>> encryptions = (List<Map<String, Object>>) v.get("encryptions");
        for (int seq = 0; seq < encryptions.size(); seq++) {
            Map<String, Object> e = encryptions.get(seq);
            assertArrayEquals(hex(e, "pt"), hpke.open(ctx, hex(e, "aad"), hex(e, "ct"), seq), "encryption " + seq);
        }
        for (Map<String, Object> x : (List<Map<String, Object>>) v.get("exports")) {
            assertArrayEquals(hex(x, "exported_value"), hpke.export(ctx, hex(x, "exporter_context"), (Integer) x.get("L")));
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("joseVectors")
    @SuppressWarnings("unchecked")
    void joseVectorsDecrypt(Map<String, Object> v) throws Exception {
        Map<String, Object> jwk = (Map<String, Object>) v.get("jwk");
        HpkeAlgorithm alg = HpkeAlgorithm.fromJose((String) v.get("alg")).orElseThrow();
        HpkeKeys.HpkePrivateKey key = new HpkeKeys.HpkePrivateKey(alg, B64.decode((String) jwk.get("priv")));
        assertArrayEquals(B64.decode((String) jwk.get("pub")), key.publicKey().getEncoded(), "pub from priv");
        HpkeJwe.Decrypted d = HpkeJwe.decrypt((String) v.get("compact"), key);
        assertTrue(new String(d.plaintext(), StandardCharsets.UTF_8).startsWith("You can trust us"));
        assertEquals(alg.keyEncryption(), d.header().containsKey("ek"));
    }

    @ParameterizedTest
    @EnumSource(HpkeAlgorithm.class)
    void roundTripAndTampering(HpkeAlgorithm alg) throws Exception {
        HpkeKeys.HpkePrivateKey key = HpkeKeys.generate(alg, RANDOM);
        byte[] msg = "{\"sub\":\"alice\"}".getBytes(StandardCharsets.UTF_8);
        String jwe = HpkeJwe.encrypt(msg, key.publicKey(), "k1", "A256GCM", RANDOM);
        assertArrayEquals(msg, HpkeJwe.decrypt(jwe, key).plaintext());

        String[] p = jwe.split("\\.", -1);
        // flip one byte of the ciphertext: AEAD failure
        byte[] ct = B64.decode(p[3]);
        ct[0] ^= 1;
        String tampered = p[0] + "." + p[1] + "." + p[2] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(ct) + "." + p[4];
        assertThrows(GeneralSecurityException.class, () -> HpkeJwe.decrypt(tampered, key));
        // another key of the same algorithm cannot decrypt (ML-KEM implicit rejection yields a wrong secret)
        assertThrows(GeneralSecurityException.class, () -> HpkeJwe.decrypt(jwe, HpkeKeys.generate(alg, RANDOM)));
    }

    @Test
    void keyEncryptionBindsTheContentEncryptionAlgorithm() throws Exception {
        HpkeKeys.HpkePrivateKey key = HpkeKeys.generate(HpkeAlgorithm.HPKE_10_KE, RANDOM);
        String jwe = HpkeJwe.encrypt("x".getBytes(StandardCharsets.UTF_8), key.publicKey(), null, "A256GCM", RANDOM);
        String[] p = jwe.split("\\.", -1);
        Map<String, Object> header = MAPPER.readValue(B64.decode(p[0]), new TypeReference<>() { });
        // rewriting "enc" changes Recipient_structure, so the CEK cannot be opened
        header.put("enc", "A128GCM");
        String h = Base64.getUrlEncoder().withoutPadding().encodeToString(MAPPER.writeValueAsBytes(header));
        assertThrows(GeneralSecurityException.class, () -> HpkeJwe.decrypt(h + "." + p[1] + "." + p[2] + "." + p[3] + "." + p[4], key));
    }

    @Test
    void recipientStructureMatchesDraftExample() {
        // draft-ietf-jose-hpke-encrypt-22 Section 6.1.1
        assertEquals("4a4f53452d48504b452072637074ff4131323847434dff", HEX.formatHex(HpkeJwe.recipientStructure("A128GCM")));
    }

    @Test
    void algorithmMismatchAndInvalidKeysAreRefused() {
        HpkeKeys.HpkePrivateKey k12 = HpkeKeys.generate(HpkeAlgorithm.HPKE_12_KE, RANDOM);
        HpkeKeys.HpkePrivateKey k13 = HpkeKeys.generate(HpkeAlgorithm.HPKE_13_KE, RANDOM);
        String jwe = HpkeJwe.encrypt(new byte[] { 1 }, k12.publicKey(), null, "A128GCM", RANDOM);
        assertThrows(GeneralSecurityException.class, () -> HpkeJwe.decrypt(jwe, k13));
        // a P-384 point that is not on the curve
        byte[] pub = HpkeKeys.generate(HpkeAlgorithm.HPKE_10_KE, RANDOM).publicKey().getEncoded();
        pub[pub.length - 1] ^= 1;
        HpkeKeys.HpkePublicKey bad = new HpkeKeys.HpkePublicKey(HpkeAlgorithm.HPKE_10_KE, pub);
        assertThrows(IllegalStateException.class, () -> HpkeJwe.encrypt(new byte[] { 1 }, bad, null, "A256GCM", RANDOM));
        assertThrows(IllegalArgumentException.class, () -> new HpkeKeys.HpkePublicKey(HpkeAlgorithm.HPKE_10_KE, new byte[10]));
    }

    @Test
    void privateKeyIsNotExportedAndCanBeDestroyed() {
        HpkeKeys.HpkePrivateKey k = HpkeKeys.generate(HpkeAlgorithm.HPKE_9_KE, RANDOM);
        assertNull(k.getEncoded());
        k.destroy();
        assertTrue(k.isDestroyed());
        assertThrows(IllegalStateException.class, k::seed);
    }

    @Test
    void akpCodecRoundTrip() {
        HpkeAkpKeyCodec codec = new HpkeAkpKeyCodec();
        assertTrue(codec.supports("HPKE-10-KE"));
        assertFalse(codec.supports("ML-DSA-87"));
        HpkeKeys.HpkePublicKey pk = HpkeKeys.generate(HpkeAlgorithm.HPKE_10_KE, RANDOM).publicKey();
        byte[] raw = codec.encodePublicKey(pk, "HPKE-10-KE");
        assertEquals(pk, codec.decodePublicKey(raw, "HPKE-10-KE"));
        assertThrows(IllegalArgumentException.class, () -> codec.encodePublicKey(pk, "HPKE-8-KE"));
    }
}
