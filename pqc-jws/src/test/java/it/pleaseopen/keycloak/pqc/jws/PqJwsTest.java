package it.pleaseopen.keycloak.pqc.jws;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;

import it.pleaseopen.keycloak.pqc.common.MlDsaKeys;
import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.keycloak.TokenVerifier;
import org.keycloak.common.VerificationException;
import org.keycloak.crypto.KeyType;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.crypto.SignatureException;
import org.keycloak.jose.jws.JWSBuilder;
import org.keycloak.jose.jws.JWSInput;
import org.keycloak.representations.AccessToken;

class PqJwsTest {

    private static KeyWrapper key(PqAlgorithm alg, int seedByte) throws Exception {
        byte[] seed = new byte[32];
        seed[0] = (byte) seedByte;
        KeyPair kp = MlDsaKeys.fromSeed(alg, seed);
        KeyWrapper k = new KeyWrapper();
        k.setKid("kid-" + alg.jose() + "-" + seedByte);
        k.setAlgorithm(alg.jose());
        k.setType(KeyType.AKP);
        k.setUse(KeyUse.SIG);
        k.setPublicKey(kp.getPublic());
        k.setPrivateKey(kp.getPrivate());
        return k;
    }

    @ParameterizedTest
    @EnumSource(value = PqAlgorithm.class, names = { "ML_DSA_44", "ML_DSA_65", "ML_DSA_87" })
    void tokenSignedAndVerifiedThroughKeycloakApis(PqAlgorithm alg) throws Exception {
        KeyWrapper k = key(alg, 1);
        AccessToken token = new AccessToken();
        token.issuer("https://idp.example").subject("alice");
        token.exp(Long.MAX_VALUE / 1000);
        String jws = new JWSBuilder().type("JWT").jsonContent(token).sign(new PqSignerContext(alg, k));

        JWSInput input = new JWSInput(jws);
        assertEquals(alg.jose(), input.getHeader().getRawAlgorithm());
        assertEquals(k.getKid(), input.getHeader().getKeyId());
        assertEquals(alg.signatureLength(), input.getSignature().length);

        AccessToken verified = TokenVerifier.create(jws, AccessToken.class)
                .verifierContext(new PqVerifierContext(alg, k)).verify().getToken();
        assertEquals("alice", verified.getSubject());
    }

    @Test
    void tamperedPayloadFails() throws Exception {
        KeyWrapper k = key(PqAlgorithm.ML_DSA_87, 1);
        String jws = new JWSBuilder().jsonContent(new AccessToken().subject("alice")).sign(new PqSignerContext(PqAlgorithm.ML_DSA_87, k));
        String[] p = jws.split("\\.");
        String forged = p[0] + "." + java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"sub\":\"mallory\"}".getBytes(StandardCharsets.UTF_8)) + "." + p[2];
        assertThrows(VerificationException.class, () -> TokenVerifier.create(forged, AccessToken.class)
                .verifierContext(new PqVerifierContext(PqAlgorithm.ML_DSA_87, k)).verify());
    }

    @Test
    void keyOfAnotherAlgorithmIsRefused() throws Exception {
        KeyWrapper k44 = key(PqAlgorithm.ML_DSA_44, 1);
        assertThrows(VerificationException.class, () -> new PqVerifierContext(PqAlgorithm.ML_DSA_87, k44));
        assertThrows(SignatureException.class, () -> new PqSignerContext(PqAlgorithm.ML_DSA_87, k44));

        // Key wrapper lying about its algorithm (e.g. client JWKS with a wrong "alg"): the encoding wins.
        KeyWrapper liar = key(PqAlgorithm.ML_DSA_44, 2);
        liar.setAlgorithm(null);
        PqVerifierContext ctx = new PqVerifierContext(PqAlgorithm.ML_DSA_87, liar);
        assertThrows(VerificationException.class, () -> ctx.verify(new byte[] { 1 }, new byte[PqAlgorithm.ML_DSA_87.signatureLength()]));
    }

    @Test
    void nonAkpKeyIsRefused() throws Exception {
        KeyWrapper k = key(PqAlgorithm.ML_DSA_65, 1);
        k.setType(KeyType.OKP);
        assertThrows(VerificationException.class, () -> new PqVerifierContext(PqAlgorithm.ML_DSA_65, k));
        assertThrows(VerificationException.class, () -> new PqVerifierContext(PqAlgorithm.ML_DSA_65, null));
    }

    @Test
    void wrongKeyOfSameAlgorithmDoesNotVerify() throws Exception {
        KeyWrapper a = key(PqAlgorithm.ML_DSA_65, 1);
        KeyWrapper b = key(PqAlgorithm.ML_DSA_65, 2);
        byte[] data = "x".getBytes();
        byte[] sig = new PqSignerContext(PqAlgorithm.ML_DSA_65, a).sign(data);
        assertTrue(new PqVerifierContext(PqAlgorithm.ML_DSA_65, a).verify(data, sig));
        assertFalse(new PqVerifierContext(PqAlgorithm.ML_DSA_65, b).verify(data, sig));
    }

    @Test
    void factoriesUseJoseIdsAndAkpPrivateClaims() {
        assertEquals("ML-DSA-87", new PqSignatureProviderFactory.MlDsa87().getId());
        assertEquals(java.util.Set.of("priv"), new PqSignatureProviderFactory.MlDsa44().getJwkPrivateKeyClaims());
        assertEquals("ML-DSA-65", new PqClientSignatureVerifierProviderFactory.MlDsa65().getId());
        assertEquals("SHA-512", new PqSignerContextProbe().hash());
    }

    private static final class PqSignerContextProbe {
        String hash() {
            try {
                return new PqSignerContext(PqAlgorithm.ML_DSA_87, key(PqAlgorithm.ML_DSA_87, 1)).getHashAlgorithm();
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }
    }
}
