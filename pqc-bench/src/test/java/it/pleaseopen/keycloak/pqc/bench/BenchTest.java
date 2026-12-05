package it.pleaseopen.keycloak.pqc.bench;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeAlgorithm;

/** Runs the benchmark with a minimal budget: every algorithm is exercised and the reported sizes are exact. */
class BenchTest {

    private static Bench.Report report;
    private static Map<String, Bench.SignatureRow> sigs;
    private static Map<String, Bench.KemRow> kems;

    @BeforeAll
    static void run() throws Exception {
        report = new Bench(1, 2).run();
        sigs = report.signatures().stream().collect(Collectors.toMap(Bench.SignatureRow::alg, Function.identity()));
        kems = report.kems().stream().collect(Collectors.toMap(Bench.KemRow::alg, Function.identity()));
    }

    @Test
    void everyAlgorithmIsMeasured() {
        assertEquals(5 + PqAlgorithm.values().length, sigs.size());
        assertEquals(HpkeAlgorithm.keyEncryptionAlgorithms().length, kems.size());
        for (Bench.SignatureRow s : report.signatures()) {
            assertTrue(s.sign().iterations() >= 2 && s.sign().medianUs() > 0, s.alg());
            assertTrue(s.verify().p95Us() >= s.verify().medianUs(), s.alg());
        }
    }

    @Test
    void signatureSizesMatchTheAlgorithms() {
        for (PqAlgorithm alg : PqAlgorithm.values()) {
            Bench.SignatureRow s = sigs.get(alg.jose());
            assertEquals(alg.publicKeyLength(), s.publicKeyBytes(), alg.jose());
            if (alg.fixedSignatureLength()) {
                assertEquals(alg.signatureLength(), s.signatureBytes(), alg.jose());
                assertEquals(Bench.jwsLength(alg.jose(), alg.signatureLength()), s.jwsChars(), alg.jose());
            }
        }
        assertEquals(256, sigs.get("RS256").signatureBytes());
        assertEquals(96, sigs.get("ES384").signatureBytes());
        assertEquals(64, sigs.get("EdDSA").signatureBytes());
        // the project default: the access token stays under the common 8 KB header limit
        int composite = sigs.get("ML-DSA-87-ES384").jwsChars();
        assertTrue(composite > 6000 && composite < 8192, "ML-DSA-87-ES384 JWS of " + composite);
    }

    @Test
    void kemSizesAndNestedJwe() {
        assertEquals(1568 + 97, kems.get("HPKE-10-KE").publicKeyBytes());
        assertEquals(1568 + 97, kems.get("HPKE-10-KE").encapsulationBytes());
        assertEquals(1120, kems.get("HPKE-9-KE").encapsulationBytes());
        assertEquals(21696, kems.get("HPKE-X-FRODO1344-SHAKE-KE").encapsulationBytes());
        int idToken = sigs.get("ML-DSA-87-ES384").jwsChars();
        for (Bench.KemRow k : report.kems()) {
            assertTrue(k.jweChars() > idToken + Bench.b64Length(k.encapsulationBytes()), k.alg());
        }
    }

    @Test
    void markdownReport() throws Exception {
        String md = Bench.markdown(report, 1);
        assertTrue(md.contains("| `ML-DSA-87-ES384` |"));
        assertTrue(md.contains("| `HPKE-10-KE` |"));
        assertTrue(md.contains("### KEM"));
    }
}
