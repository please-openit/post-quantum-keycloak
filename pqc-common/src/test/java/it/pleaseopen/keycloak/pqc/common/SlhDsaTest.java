package it.pleaseopen.keycloak.pqc.common;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.util.Base64;

import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class SlhDsaTest {

    private static final Base64.Decoder B64U = Base64.getUrlDecoder();

    @Test
    void draftExamplesImportAndRecomputePublicKey() throws Exception {
        for (JsonNode k : Vectors.load("draft-cose-sphincs-plus-11-jwk.json").get("keys")) {
            String json = "{\"kty\":\"AKP\",\"alg\":\"" + k.get("alg").asText() + "\",\"pub\":\"" + k.get("pub").asText()
                    + "\",\"priv\":\"" + k.get("priv").asText() + "\"}";
            AkpJwk jwk = AkpJwk.parse(json);
            KeyPair kp = jwk.keyPair();
            assertArrayEquals(B64U.decode(k.get("pub").asText()), PqKeys.rawPublicKey(kp.getPublic()));
            assertEquals(jwk.algorithm(), PqKeys.algorithmOf(kp.getPrivate()).orElseThrow());
            byte[] sig = PqSignatures.sign(jwk.algorithm(), kp.getPrivate(), "hello".getBytes());
            assertTrue(PqSignatures.verify(jwk.algorithm(), kp.getPublic(), "hello".getBytes(), sig));
        }
    }

    @Test
    void privateKeyWithForgedRootIsRefused() throws Exception {
        JsonNode k = Vectors.load("draft-cose-sphincs-plus-11-jwk.json").get("keys").get(0);
        byte[] priv = B64U.decode(k.get("priv").asText());
        priv[63] ^= 1;
        GeneralSecurityException e = assertThrows(GeneralSecurityException.class,
                () -> SlhDsaKeys.fromPrivate(PqAlgorithm.SLH_DSA_SHA2_128S, priv));
        assertTrue(e.getMessage().contains("PK.root"));
        assertThrows(GeneralSecurityException.class, () -> SlhDsaKeys.fromPrivate(PqAlgorithm.SLH_DSA_SHA2_128S, new byte[63]));
        assertThrows(GeneralSecurityException.class, () -> SlhDsaKeys.fromPrivate(PqAlgorithm.ML_DSA_44, new byte[64]));
    }

    @ParameterizedTest
    @EnumSource(value = PqAlgorithm.class, names = { "SLH_DSA_SHA2_128S", "SLH_DSA_SHAKE_128S", "SLH_DSA_SHA2_256S",
            "SLH_DSA_SHAKE_256S", "SLH_DSA_SHAKE_256F" })
    void generateSignVerifyAndCodec(PqAlgorithm alg) throws Exception {
        byte[] priv = PqKeyMaterial.generate(alg, new SecureRandom());
        assertEquals(alg.privateKeyLength(), priv.length);
        KeyPair kp = PqKeyMaterial.keyPair(alg, priv);
        byte[] data = "token".getBytes();
        byte[] sig = PqSignatures.sign(alg, kp.getPrivate(), data);
        assertEquals(alg.signatureLength(), sig.length);
        assertTrue(PqSignatures.verify(alg, kp.getPublic(), data, sig));
        sig[5] ^= 1;
        assertFalse(PqSignatures.verify(alg, kp.getPublic(), data, sig));

        PqAkpKeyCodec codec = new PqAkpKeyCodec();
        assertTrue(codec.supports(alg.jose()));
        byte[] pub = codec.encodePublicKey(kp.getPublic(), alg.jose());
        assertEquals(alg.publicKeyLength(), pub.length);
        assertEquals(kp.getPublic(), codec.decodePublicKey(pub, alg.jose()));
        assertEquals(alg, AkpJwk.parse(AkpJwk.of(alg, priv).toJson()).algorithm());
    }

    @Test
    void codecLeavesMlDsaToTheCoreAndRejectsMismatches() throws Exception {
        PqAkpKeyCodec codec = new PqAkpKeyCodec();
        assertFalse(codec.supports("ML-DSA-87"));
        assertFalse(codec.supports("RS256"));
        KeyPair kp = PqKeyMaterial.keyPair(PqAlgorithm.SLH_DSA_SHAKE_128S, PqKeyMaterial.generate(PqAlgorithm.SLH_DSA_SHAKE_128S, new SecureRandom()));
        assertThrows(IllegalArgumentException.class, () -> codec.encodePublicKey(kp.getPublic(), "SLH-DSA-SHA2-128s"));
        assertThrows(IllegalArgumentException.class, () -> codec.decodePublicKey(new byte[31], "SLH-DSA-SHA2-128s"));
    }

    @Test
    void verifyingWithAnotherParameterSetKeyFails() throws Exception {
        KeyPair shake = PqKeyMaterial.keyPair(PqAlgorithm.SLH_DSA_SHAKE_128S, PqKeyMaterial.generate(PqAlgorithm.SLH_DSA_SHAKE_128S, new SecureRandom()));
        byte[] sig = PqSignatures.sign(PqAlgorithm.SLH_DSA_SHAKE_128S, shake.getPrivate(), new byte[] { 1 });
        assertThrows(GeneralSecurityException.class,
                () -> PqSignatures.verify(PqAlgorithm.SLH_DSA_SHA2_128S, shake.getPublic(), new byte[] { 1 }, sig));
    }
}
