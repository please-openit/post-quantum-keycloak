package it.pleaseopen.keycloak.pqc.webauthn;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.EnumSet;
import java.util.Set;
import java.util.function.Consumer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import com.fasterxml.jackson.dataformat.cbor.CBORFactory;
import com.fasterxml.jackson.dataformat.cbor.CBORGenerator;

import it.pleaseopen.keycloak.pqc.common.PqKeys;
import it.pleaseopen.keycloak.pqc.common.PqSignatures;
import it.pleaseopen.keycloak.pqc.webauthn.PqcWebAuthn.CoseAlgorithm;
import it.pleaseopen.keycloak.pqc.webauthn.PqcWebAuthn.RelyingParty;
import it.pleaseopen.keycloak.pqc.webauthn.PqcWebAuthn.VerificationException;

/** Each check of the registration and authentication ceremonies, driven by a software ML-DSA authenticator. */
class PqcWebAuthnTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final RelyingParty RP = new RelyingParty("localhost", Set.of("http://localhost:8080"), false);
    private static final Set<CoseAlgorithm> ALL = EnumSet.allOf(CoseAlgorithm.class);
    private static final CBORFactory CBOR = new CBORFactory();

    /** Software authenticator; every field can be bent by a test to produce a faulty ceremony. */
    static final class Authenticator {
        CoseAlgorithm alg = CoseAlgorithm.ML_DSA_65;
        KeyPair keyPair;
        byte[] credentialId = random(32);
        String type;
        String origin = "http://localhost:8080";
        String rpId = "localhost";
        int flags = PqcWebAuthn.FLAG_UP | PqcWebAuthn.FLAG_UV;
        long signCount = 0;
        boolean crossOrigin;
        int coseKty = PqcWebAuthn.COSE_KTY_AKP;
        Integer coseAlg;
        byte[] cosePub;
        byte[] cosePrivate;
        java.security.PrivateKey signingKey;

        Authenticator(CoseAlgorithm alg) throws Exception {
            this.alg = alg;
            KeyPairGenerator g = KeyPairGenerator.getInstance(alg.algorithm().jcaName());
            keyPair = g.generateKeyPair();
        }

        byte[] clientData(byte[] challenge) {
            return ("{\"type\":\"" + type + "\",\"challenge\":\"" + Base64.getUrlEncoder().withoutPadding().encodeToString(challenge)
                    + "\",\"origin\":\"" + origin + "\",\"crossOrigin\":" + crossOrigin + "}").getBytes(StandardCharsets.UTF_8);
        }

        byte[] coseKey() throws Exception {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try (CBORGenerator g = CBOR.createGenerator(out)) {
                g.writeStartObject(cosePrivate == null ? 3 : 4);
                g.writeFieldId(1);
                g.writeNumber(coseKty);
                g.writeFieldId(3);
                g.writeNumber(coseAlg != null ? coseAlg : alg.id());
                g.writeFieldId(-1);
                g.writeBinary(cosePub != null ? cosePub : PqKeys.rawPublicKey(keyPair.getPublic()));
                if (cosePrivate != null) {
                    g.writeFieldId(-2);
                    g.writeBinary(cosePrivate);
                }
                g.writeEndObject();
            }
            return out.toByteArray();
        }

        byte[] authData(boolean attested) throws Exception {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.write(PqcWebAuthn.sha256(rpId.getBytes(StandardCharsets.UTF_8)));
            out.write(flags | (attested ? PqcWebAuthn.FLAG_AT : 0));
            out.write(new byte[] { (byte) (signCount >>> 24), (byte) (signCount >>> 16), (byte) (signCount >>> 8), (byte) signCount });
            if (attested) {
                out.write(new byte[16]);
                out.write(credentialId.length >>> 8);
                out.write(credentialId.length);
                out.write(credentialId);
                out.write(coseKey());
            }
            return out.toByteArray();
        }

        byte[] sign(byte[] data) throws Exception {
            return PqSignatures.sign(alg.algorithm(), signingKey != null ? signingKey : keyPair.getPrivate(), data);
        }

        record Created(byte[] clientData, byte[] attestationObject) {
        }

        Created create(byte[] challenge, String fmt, Consumer<CBORGenerator> extraAttStmt) throws Exception {
            return create(challenge, fmt, extraAttStmt, extraAttStmt == null ? 0 : 1);
        }

        /** CTAP2 canonical CBOR uses definite lengths only: map sizes are given explicitly. */
        Created create(byte[] challenge, String fmt, Consumer<CBORGenerator> extraAttStmt, int extraEntries) throws Exception {
            if (type == null) {
                type = "webauthn.create";
            }
            byte[] clientData = clientData(challenge);
            byte[] authData = authData(true);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            try (CBORGenerator g = CBOR.createGenerator(out)) {
                g.writeStartObject(3);
                g.writeStringField("fmt", fmt);
                g.writeFieldName("attStmt");
                g.writeStartObject(("packed".equals(fmt) ? 2 : 0) + extraEntries);
                if ("packed".equals(fmt)) {
                    g.writeNumberField("alg", alg.id());
                    g.writeBinaryField("sig", sign(PqcWebAuthn.concat(authData, PqcWebAuthn.sha256(clientData))));
                }
                if (extraAttStmt != null) {
                    extraAttStmt.accept(g);
                }
                g.writeEndObject();
                g.writeBinaryField("authData", authData);
                g.writeEndObject();
            }
            return new Created(clientData, out.toByteArray());
        }

        record Asserted(byte[] clientData, byte[] authenticatorData, byte[] signature) {
        }

        Asserted get(byte[] challenge) throws Exception {
            byte[] clientData = clientData(challenge);
            byte[] authData = authData(false);
            return new Asserted(clientData, authData, sign(PqcWebAuthn.concat(authData, PqcWebAuthn.sha256(clientData))));
        }
    }

    static byte[] random(int n) {
        byte[] b = new byte[n];
        RANDOM.nextBytes(b);
        return b;
    }

    static String reason(org.junit.jupiter.api.function.Executable e) {
        return assertThrows(VerificationException.class, e).reason();
    }

    @ParameterizedTest
    @EnumSource(CoseAlgorithm.class)
    void registrationAndAuthenticationRoundTrip(CoseAlgorithm alg) throws Exception {
        Authenticator a = new Authenticator(alg);
        byte[] challenge = random(32);
        for (String fmt : new String[] { "none", "packed" }) {
            Authenticator.Created c = a.create(challenge, fmt, null);
            PqcWebAuthn.Registration r = PqcWebAuthn.verifyRegistration(RP, challenge, c.clientData(), c.attestationObject(), ALL);
            assertEquals(alg, r.algorithm());
            assertArrayEquals(a.credentialId, r.credentialId());
            assertArrayEquals(PqKeys.rawPublicKey(a.keyPair.getPublic()), r.publicKey());
            assertEquals(fmt, r.format());
            assertTrue(r.userVerified());
        }
        a.type = "webauthn.get";
        a.signCount = 5;
        byte[] c2 = random(32);
        Authenticator.Asserted s = a.get(c2);
        assertEquals(5, PqcWebAuthn.verifyAssertion(RP, c2, s.clientData(), s.authenticatorData(), s.signature(), alg,
                PqKeys.rawPublicKey(a.keyPair.getPublic()), 4));
    }

    @Test
    void clientDataChecks() throws Exception {
        byte[] challenge = random(32);
        Authenticator a = new Authenticator(CoseAlgorithm.ML_DSA_44);
        Authenticator.Created ok = a.create(challenge, "none", null);
        assertEquals("bad_challenge", reason(() -> PqcWebAuthn.verifyRegistration(RP, random(32), ok.clientData(), ok.attestationObject(), ALL)));

        a.type = "webauthn.get";
        Authenticator.Created wrongType = a.create(challenge, "none", null);
        assertEquals("bad_type", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, wrongType.clientData(), wrongType.attestationObject(), ALL)));

        a.type = "webauthn.create";
        a.origin = "http://evil.localhost:8080";
        Authenticator.Created wrongOrigin = a.create(challenge, "none", null);
        assertEquals("bad_origin", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, wrongOrigin.clientData(), wrongOrigin.attestationObject(), ALL)));

        a.origin = "http://localhost:8080";
        a.crossOrigin = true;
        Authenticator.Created cross = a.create(challenge, "none", null);
        assertEquals("cross_origin", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, cross.clientData(), cross.attestationObject(), ALL)));
    }

    @Test
    void authenticatorDataChecks() throws Exception {
        byte[] challenge = random(32);
        Authenticator a = new Authenticator(CoseAlgorithm.ML_DSA_65);
        a.rpId = "example.com";
        Authenticator.Created otherRp = a.create(challenge, "packed", null);
        assertEquals("bad_rp_id", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, otherRp.clientData(), otherRp.attestationObject(), ALL)));

        a.rpId = "localhost";
        a.flags = PqcWebAuthn.FLAG_UV;
        Authenticator.Created noUp = a.create(challenge, "packed", null);
        assertEquals("user_not_present", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, noUp.clientData(), noUp.attestationObject(), ALL)));

        a.flags = PqcWebAuthn.FLAG_UP;
        Authenticator.Created noUv = a.create(challenge, "packed", null);
        RelyingParty strict = new RelyingParty(RP.id(), RP.origins(), true);
        assertEquals("user_not_verified", reason(() -> PqcWebAuthn.verifyRegistration(strict, challenge, noUv.clientData(), noUv.attestationObject(), ALL)));
        assertFalse(PqcWebAuthn.verifyRegistration(RP, challenge, noUv.clientData(), noUv.attestationObject(), ALL).userVerified());

        a.flags = PqcWebAuthn.FLAG_UP | PqcWebAuthn.FLAG_BS;
        Authenticator.Created bsWithoutBe = a.create(challenge, "packed", null);
        assertEquals("malformed_authenticator_data", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, bsWithoutBe.clientData(), bsWithoutBe.attestationObject(), ALL)));

        // trailing bytes after the COSE key (ED flag not set)
        a.flags = PqcWebAuthn.FLAG_UP;
        byte[] authData = a.authData(true);
        byte[] trailing = PqcWebAuthn.concat(authData, new byte[] { 0 });
        assertEquals("malformed_authenticator_data", reason(() -> PqcWebAuthn.parseAuthenticatorData(trailing)));
        assertEquals("malformed_authenticator_data", reason(() -> PqcWebAuthn.parseAuthenticatorData(new byte[36])));
        // truncated COSE key
        byte[] truncated = java.util.Arrays.copyOf(authData, authData.length - 10);
        assertEquals("malformed_cbor", reason(() -> PqcWebAuthn.parseAuthenticatorData(truncated)));
    }

    @Test
    void coseKeyChecks() throws Exception {
        byte[] challenge = random(32);
        Authenticator a = new Authenticator(CoseAlgorithm.ML_DSA_87);
        a.coseKty = 2;
        Authenticator.Created ec = a.create(challenge, "none", null);
        assertEquals("bad_cose_key", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, ec.clientData(), ec.attestationObject(), ALL)));

        a.coseKty = PqcWebAuthn.COSE_KTY_AKP;
        a.cosePub = new byte[100];
        Authenticator.Created shortPub = a.create(challenge, "none", null);
        assertEquals("bad_cose_key", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, shortPub.clientData(), shortPub.attestationObject(), ALL)));

        a.cosePub = null;
        a.cosePrivate = new byte[32];
        Authenticator.Created withPrivate = a.create(challenge, "none", null);
        assertEquals("bad_cose_key", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, withPrivate.clientData(), withPrivate.attestationObject(), ALL)));

        a.cosePrivate = null;
        a.coseAlg = -7; // ES256 label on an AKP key
        Authenticator.Created es256 = a.create(challenge, "none", null);
        assertEquals("algorithm_not_allowed", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, es256.clientData(), es256.attestationObject(), ALL)));

        a.coseAlg = null;
        Authenticator.Created ok = a.create(challenge, "none", null);
        assertEquals("algorithm_not_allowed", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, ok.clientData(), ok.attestationObject(),
                EnumSet.of(CoseAlgorithm.ML_DSA_44))));
    }

    @Test
    void attestationStatementChecks() throws Exception {
        byte[] challenge = random(32);
        Authenticator a = new Authenticator(CoseAlgorithm.ML_DSA_65);
        Authenticator.Created x5c = a.create(challenge, "packed", g -> {
            try {
                g.writeFieldName("x5c");
                g.writeStartArray(1);
                g.writeBinary(new byte[10]);
                g.writeEndArray();
            } catch (java.io.IOException e) {
                throw new IllegalStateException(e);
            }
        });
        assertEquals("unsupported_attestation", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, x5c.clientData(), x5c.attestationObject(), ALL)));

        Authenticator.Created tpm = a.create(challenge, "tpm", null);
        assertEquals("unsupported_attestation", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, tpm.clientData(), tpm.attestationObject(), ALL)));

        Authenticator.Created noneWithStmt = a.create(challenge, "none", g -> {
            try {
                g.writeNumberField("alg", -49);
            } catch (java.io.IOException e) {
                throw new IllegalStateException(e);
            }
        });
        assertEquals("malformed_attestation", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, noneWithStmt.clientData(), noneWithStmt.attestationObject(), ALL)));

        // packed self-attestation signed by another key than the attested credential key
        a.signingKey = new Authenticator(CoseAlgorithm.ML_DSA_65).keyPair.getPrivate();
        Authenticator.Created forged = a.create(challenge, "packed", null);
        assertEquals("bad_attestation_signature", reason(() -> PqcWebAuthn.verifyRegistration(RP, challenge, forged.clientData(), forged.attestationObject(), ALL)));
    }

    @Test
    void assertionChecks() throws Exception {
        Authenticator a = new Authenticator(CoseAlgorithm.ML_DSA_44);
        a.type = "webauthn.get";
        byte[] pub = PqKeys.rawPublicKey(a.keyPair.getPublic());
        byte[] challenge = random(32);
        a.signCount = 10;
        Authenticator.Asserted s = a.get(challenge);
        assertEquals("counter_regression", reason(() -> PqcWebAuthn.verifyAssertion(RP, challenge, s.clientData(), s.authenticatorData(), s.signature(),
                CoseAlgorithm.ML_DSA_44, pub, 10)));
        assertEquals("bad_signature", reason(() -> PqcWebAuthn.verifyAssertion(RP, challenge, s.clientData(), s.authenticatorData(), s.signature(),
                CoseAlgorithm.ML_DSA_44, PqKeys.rawPublicKey(new Authenticator(CoseAlgorithm.ML_DSA_44).keyPair.getPublic()), 0)));
        byte[] tampered = s.authenticatorData().clone();
        tampered[36] ^= 1; // counter changed after signing
        assertEquals("bad_signature", reason(() -> PqcWebAuthn.verifyAssertion(RP, challenge, s.clientData(), tampered, s.signature(),
                CoseAlgorithm.ML_DSA_44, pub, 0)));
        assertEquals("bad_challenge", reason(() -> PqcWebAuthn.verifyAssertion(RP, random(32), s.clientData(), s.authenticatorData(), s.signature(),
                CoseAlgorithm.ML_DSA_44, pub, 0)));

        // authenticators without a counter (always 0) are accepted
        a.signCount = 0;
        Authenticator.Asserted zero = a.get(challenge);
        assertEquals(0, PqcWebAuthn.verifyAssertion(RP, challenge, zero.clientData(), zero.authenticatorData(), zero.signature(),
                CoseAlgorithm.ML_DSA_44, pub, 0));

        // a registration response replayed as an assertion
        a.type = "webauthn.create";
        Authenticator.Created c = a.create(challenge, "none", null);
        assertEquals("bad_type", reason(() -> PqcWebAuthn.verifyAssertion(RP, challenge, c.clientData(), a.authData(true), new byte[2420],
                CoseAlgorithm.ML_DSA_44, pub, 0)));
    }

    @Test
    void cborScanner() throws Exception {
        // indefinite-length map (0xbf ... 0xff) is refused
        assertEquals("malformed_cbor", reason(() -> Cbor.itemLength(new byte[] { (byte) 0xbf, 0x01, 0x02, (byte) 0xff }, 0)));
        // 2-byte length string, nested arrays, float
        assertEquals(4, Cbor.itemLength(new byte[] { 0x59, 0x00, 0x01, 0x41 }, 0));
        assertEquals(6, Cbor.itemLength(new byte[] { (byte) 0x82, (byte) 0x81, 0x01, (byte) 0xf9, 0x00, 0x00 }, 0));
        // deep nesting is bounded
        byte[] deep = new byte[40];
        java.util.Arrays.fill(deep, (byte) 0x81);
        assertEquals("malformed_cbor", reason(() -> Cbor.itemLength(deep, 0)));
        // huge declared length
        assertEquals("malformed_cbor", reason(() -> Cbor.itemLength(new byte[] { 0x5b, 0x7f, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff }, 0)));
    }
}
