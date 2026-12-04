package it.pleaseopen.keycloak.pqc.common;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.Base64;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class MlDsaJoseTest {

    private static final Base64.Decoder B64U = Base64.getUrlDecoder();

    @Test
    void rfc9964AppendixA1() throws Exception {
        JsonNode v = Vectors.load("rfc9964-a1-mldsa44.json");
        JsonNode jwk = v.get("jwk");
        KeyPair kp = MlDsaKeys.fromSeed(PqAlgorithm.ML_DSA_44, Vectors.hex(v, "priv"));
        assertArrayEquals(B64U.decode(jwk.get("pub").asText()), PqKeys.rawPublicKey(kp.getPublic()));

        String[] jws = v.get("jws").asText().split("\\.");
        byte[] signingInput = (jws[0] + "." + jws[1]).getBytes(StandardCharsets.US_ASCII);
        assertTrue(PqSignatures.verify(PqAlgorithm.ML_DSA_44, kp.getPublic(), signingInput, B64U.decode(jws[2])));
        assertArrayEquals(Vectors.hex(v, "raw_to_be_signed"), signingInput);
    }

    @ParameterizedTest
    @EnumSource(value = PqAlgorithm.class, names = { "ML_DSA_44", "ML_DSA_65", "ML_DSA_87" })
    void akpJwkRoundTrip(PqAlgorithm alg) throws Exception {
        byte[] seed = MlDsaKeys.generateSeed(new SecureRandom());
        AkpJwk jwk = AkpJwk.of(alg, seed);
        AkpJwk parsed = AkpJwk.parse(jwk.toJson());
        assertEquals(alg, parsed.algorithm());
        assertArrayEquals(seed, parsed.priv());
        KeyPair kp = parsed.keyPair();
        assertEquals(alg.publicKeyLength(), PqKeys.rawPublicKey(kp.getPublic()).length);
        byte[] sig = PqSignatures.sign(alg, kp.getPrivate(), new byte[] { 1, 2, 3 });
        assertEquals(alg.signatureLength(), sig.length);
    }

    @Test
    void akpJwkRejectsMismatchedPub() throws Exception {
        String a = AkpJwk.of(PqAlgorithm.ML_DSA_65, new byte[32]).toJson();
        String b = AkpJwk.of(PqAlgorithm.ML_DSA_65, filled(32, 7)).toJson();
        String forged = a.replaceAll("\"pub\":\"[^\"]+\"", pubOf(b));
        GeneralSecurityException e = assertThrows(GeneralSecurityException.class, () -> AkpJwk.parse(forged));
        assertTrue(e.getMessage().contains("does not match"));
    }

    @Test
    void akpJwkRejectsBadInput() {
        assertThrows(GeneralSecurityException.class, () -> AkpJwk.parse("{\"kty\":\"OKP\",\"alg\":\"ML-DSA-44\",\"priv\":\"AA\"}"));
        assertThrows(GeneralSecurityException.class, () -> AkpJwk.parse("{\"kty\":\"AKP\",\"alg\":\"ML-DSA-99\",\"priv\":\"AA\"}"));
        assertThrows(GeneralSecurityException.class, () -> AkpJwk.parse("{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\"}"));
        assertThrows(GeneralSecurityException.class, () -> AkpJwk.parse("{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"priv\":\"AAAA\"}"));
        assertThrows(GeneralSecurityException.class, () -> AkpJwk.parse("[]"));
    }

    @Test
    void verifyRefusesKeyOfAnotherParameterSet() throws Exception {
        KeyPair k44 = MlDsaKeys.fromSeed(PqAlgorithm.ML_DSA_44, new byte[32]);
        byte[] sig = PqSignatures.sign(PqAlgorithm.ML_DSA_44, k44.getPrivate(), new byte[] { 1 });
        assertThrows(GeneralSecurityException.class,
                () -> PqSignatures.verify(PqAlgorithm.ML_DSA_87, k44.getPublic(), new byte[] { 1 }, sig));
    }

    @ParameterizedTest
    @EnumSource(value = PqAlgorithm.class, names = { "ML_DSA_44", "ML_DSA_65", "ML_DSA_87" })
    void tamperedOrTruncatedSignaturesAreRejected(PqAlgorithm alg) throws Exception {
        KeyPair kp = MlDsaKeys.fromSeed(alg, filled(32, 3));
        byte[] data = "payload".getBytes();
        byte[] sig = PqSignatures.sign(alg, kp.getPrivate(), data);
        assertTrue(PqSignatures.verify(alg, kp.getPublic(), data, sig));
        byte[] flipped = sig.clone();
        flipped[10] ^= 1;
        assertFalse(PqSignatures.verify(alg, kp.getPublic(), data, flipped));
        assertFalse(PqSignatures.verify(alg, kp.getPublic(), "other".getBytes(), sig));
        assertFalse(PqSignatures.verify(alg, kp.getPublic(), data, java.util.Arrays.copyOf(sig, sig.length - 1)));
        assertFalse(PqSignatures.verify(alg, kp.getPublic(), data, new byte[0]));
    }

    @Test
    void jdkIsPreferredWhenItProvidesMlDsa() throws Exception {
        String provider = JcaProviders.signature("ML-DSA-87").getProvider().getName();
        if (Runtime.version().feature() >= 24) {
            assertEquals("SUN", provider);
        }
    }

    private static byte[] filled(int n, int v) {
        byte[] b = new byte[n];
        java.util.Arrays.fill(b, (byte) v);
        return b;
    }

    private static String pubOf(String json) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("\"pub\":\"[^\"]+\"").matcher(json);
        m.find();
        return m.group();
    }
}
