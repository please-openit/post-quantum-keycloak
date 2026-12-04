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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** draft-ietf-jose-pq-composite-sigs-07 Appendix A.1 vectors and negative cases. */
class CompositeTest {

    private static final Base64.Decoder B64U = Base64.getUrlDecoder();

    @TestFactory
    List<DynamicTest> draftVectors() throws Exception {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode v : Vectors.load("draft-jose-pq-composite-sigs-07-vectors.json")) {
            JsonNode jwk = v.get("jwk");
            PqAlgorithm alg = PqAlgorithm.fromJose(jwk.get("alg").asText()).orElseThrow();
            tests.add(DynamicTest.dynamicTest(alg.jose(), () -> {
                AkpJwk parsed = AkpJwk.parse(jwk.toString());
                KeyPair kp = parsed.keyPair();
                assertArrayEquals(Vectors.hex(v, "raw_composite_public_key"), PqKeys.rawPublicKey(kp.getPublic()));
                assertEquals(alg, PqKeys.algorithmOf(kp.getPrivate()).orElseThrow());

                String[] jws = v.get("jws").asText().split("\\.");
                byte[] input = (jws[0] + "." + jws[1]).getBytes(StandardCharsets.US_ASCII);
                byte[] sig = B64U.decode(jws[2]);
                assertArrayEquals(Vectors.hex(v, "raw_composite_signature"), sig);
                assertTrue(PqSignatures.verify(alg, kp.getPublic(), input, sig));

                byte[] ours = PqSignatures.sign(alg, kp.getPrivate(), input);
                assertTrue(ours.length <= alg.signatureLength());
                assertTrue(PqSignatures.verify(alg, kp.getPublic(), input, ours));
            }));
        }
        return tests;
    }

    @ParameterizedTest
    @EnumSource(value = PqAlgorithm.class, names = { "ML_DSA_44_ES256", "ML_DSA_65_ES256", "ML_DSA_65_ES384", "ML_DSA_87_ES384", "ML_DSA_44_ED25519" })
    void strippingOrAlteringEitherComponentFails(PqAlgorithm alg) throws Exception {
        KeyPair kp = PqKeyMaterial.keyPair(alg, PqKeyMaterial.generate(alg, new SecureRandom()));
        byte[] data = "payload".getBytes();
        byte[] sig = PqSignatures.sign(alg, kp.getPrivate(), data);
        int mldsaLen = CompositeKeys.mlDsa(alg).signatureLength();

        byte[] mldsaOnly = Arrays.copyOf(sig, mldsaLen);
        assertFalse(PqSignatures.verify(alg, kp.getPublic(), data, mldsaOnly), "ML-DSA component alone");
        byte[] tradOnly = Arrays.copyOfRange(sig, mldsaLen, sig.length);
        assertFalse(PqSignatures.verify(alg, kp.getPublic(), data, tradOnly), "classical component alone");

        byte[] badPq = sig.clone();
        badPq[7] ^= 1;
        assertFalse(PqSignatures.verify(alg, kp.getPublic(), data, badPq), "altered ML-DSA component");
        byte[] badTrad = sig.clone();
        badTrad[sig.length - 3] ^= 1;
        assertFalse(PqSignatures.verify(alg, kp.getPublic(), data, badTrad), "altered classical component");
        assertFalse(PqSignatures.verify(alg, kp.getPublic(), data, Arrays.copyOf(sig, alg.signatureLength() + 1)));
    }

    @Test
    void pureMlDsaSignatureOfTheSameKeyIsNotAValidComposite() throws Exception {
        PqAlgorithm alg = PqAlgorithm.ML_DSA_87_ES384;
        byte[] priv = PqKeyMaterial.generate(alg, new SecureRandom());
        KeyPair composite = PqKeyMaterial.keyPair(alg, priv);
        KeyPair mldsa = MlDsaKeys.fromSeed(PqAlgorithm.ML_DSA_87, Arrays.copyOf(priv, 32));
        byte[] pure = PqSignatures.sign(PqAlgorithm.ML_DSA_87, mldsa.getPrivate(), "x".getBytes());
        byte[] padded = Arrays.copyOf(pure, alg.signatureLength() - 10);
        assertFalse(PqSignatures.verify(alg, composite.getPublic(), "x".getBytes(), padded));
    }

    @Test
    void importedJwkWithForeignPubIsRefused() throws Exception {
        PqAlgorithm alg = PqAlgorithm.ML_DSA_65_ES384;
        String a = AkpJwk.of(alg, PqKeyMaterial.generate(alg, new SecureRandom())).toJson();
        String b = AkpJwk.of(alg, PqKeyMaterial.generate(alg, new SecureRandom())).toJson();
        String forged = a.replaceFirst("\"pub\":\"[^\"]+\"", b.replaceFirst("(?s).*(\"pub\":\"[^\"]+\").*", "$1"));
        assertThrows(GeneralSecurityException.class, () -> AkpJwk.parse(forged));
    }

    @Test
    void malformedClassicalComponentIsRefused() throws Exception {
        PqAlgorithm alg = PqAlgorithm.ML_DSA_87_ES384;
        byte[] priv = PqKeyMaterial.generate(alg, new SecureRandom());
        byte[] zeroScalar = priv.clone();
        Arrays.fill(zeroScalar, 32 + 7, 32 + 7 + 48, (byte) 0);
        assertThrows(GeneralSecurityException.class, () -> CompositeKeys.publicKeyFromPrivate(alg, zeroScalar));
        assertThrows(GeneralSecurityException.class, () -> CompositeKeys.publicKeyFromPrivate(alg, Arrays.copyOf(priv, 95)));
        // P-256 key material under a P-384 composite
        byte[] p256 = PqKeyMaterial.generate(PqAlgorithm.ML_DSA_65_ES256, new SecureRandom());
        assertThrows(GeneralSecurityException.class, () -> CompositeKeys.publicKeyFromPrivate(alg, Arrays.copyOf(p256, 96)));
    }

    @Test
    void codecHandlesCompositePub() throws Exception {
        PqAlgorithm alg = PqAlgorithm.ML_DSA_44_ED25519;
        KeyPair kp = PqKeyMaterial.keyPair(alg, PqKeyMaterial.generate(alg, new SecureRandom()));
        PqAkpKeyCodec codec = new PqAkpKeyCodec();
        assertTrue(codec.supports(alg.jose()));
        byte[] pub = codec.encodePublicKey(kp.getPublic(), alg.jose());
        assertEquals(alg.publicKeyLength(), pub.length);
        assertEquals(kp.getPublic(), codec.decodePublicKey(pub, alg.jose()));
    }
}
