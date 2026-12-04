package it.pleaseopen.keycloak.pqc.common;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;

import com.fasterxml.jackson.databind.JsonNode;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

/** NIST ACVP (FIPS 204) vectors: seed expansion, JDK key import and signature verification. */
class MlDsaAcvpTest {

    @TestFactory
    List<DynamicTest> keyGenFromSeedMatchesAcvp() throws Exception {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode t : Vectors.load("acvp-ml-dsa-keygen.json").get("tests")) {
            PqAlgorithm alg = PqAlgorithm.fromJose(t.get("parameterSet").asText()).orElseThrow();
            tests.add(DynamicTest.dynamicTest(alg.jose() + " tcId " + t.get("tcId").asInt(), () -> {
                KeyPair kp = MlDsaKeys.fromSeed(alg, Vectors.hex(t, "seed"));
                assertArrayEquals(Vectors.hex(t, "pk"), PqKeys.rawPublicKey(kp.getPublic()));
                assertArrayEquals(Vectors.hex(t, "sk"), expandedPrivateKey(kp));
                assertEquals(alg, PqKeys.algorithmOf(kp.getPrivate()).orElseThrow());
                byte[] data = "acvp".getBytes();
                assertTrue(PqSignatures.verify(alg, kp.getPublic(), data, PqSignatures.sign(alg, kp.getPrivate(), data)));
            }));
        }
        return tests;
    }

    @TestFactory
    List<DynamicTest> sigVerExternalPureEmptyContext() throws Exception {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode t : Vectors.load("acvp-ml-dsa-sigver.json").get("tests")) {
            PqAlgorithm alg = PqAlgorithm.fromJose(t.get("parameterSet").asText()).orElseThrow();
            tests.add(DynamicTest.dynamicTest(alg.jose() + " tcId " + t.get("tcId").asInt() + " " + t.get("reason").asText(), () -> {
                boolean ok = PqSignatures.verify(alg, PqKeys.publicKeyFromRaw(alg, Vectors.hex(t, "pk")),
                        Vectors.hex(t, "message"), Vectors.hex(t, "signature"));
                assertEquals(t.get("testPassed").asBoolean(), ok);
            }));
        }
        return tests;
    }

    /** The JDK keeps the expandedKey CHOICE we handed it: PrivateKeyInfo.privateKey = OCTET STRING(OCTET STRING sk). */
    private static byte[] expandedPrivateKey(KeyPair kp) throws Exception {
        PrivateKeyInfo info = PrivateKeyInfo.getInstance(kp.getPrivate().getEncoded());
        return ASN1OctetString.getInstance(info.parsePrivateKey()).getOctets();
    }
}
