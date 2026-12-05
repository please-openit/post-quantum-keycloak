package it.pleaseopen.keycloak.pqc.common;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.stream.Stream;

import org.bouncycastle.crypto.kems.frodo.FrodoKEMEngine;
import org.bouncycastle.crypto.params.FrodoKEMParameters;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import it.pleaseopen.keycloak.pqc.common.hpke.FrodoKemHpke;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeAlgorithm;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeJwe;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeKem;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeKeys;

/**
 * FrodoKEM as an HPKE KEM. There are no third-party vectors for this (private) construction: the known answers below
 * pin the seed -> key pair derivation, so that a BouncyCastle upgrade changing how key generation consumes randomness
 * is caught before it silently changes the realm keys.
 */
class FrodoKemHpkeTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] SEED = HexFormat.of().parseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    static Stream<Arguments> kems() {
        return Stream.of(
                Arguments.of(FrodoKemHpke.FRODO976_AES, FrodoKEMParameters.frodokem976aes, "KAT_976_AES"),
                Arguments.of(FrodoKemHpke.FRODO976_SHAKE, FrodoKEMParameters.frodokem976shake, "KAT_976_SHAKE"),
                Arguments.of(FrodoKemHpke.FRODO1344_AES, FrodoKEMParameters.frodokem1344aes, "KAT_1344_AES"),
                Arguments.of(FrodoKemHpke.FRODO1344_SHAKE, FrodoKEMParameters.frodokem1344shake, "KAT_1344_SHAKE"));
    }

    static String sha256(byte[] b) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));
    }

    @ParameterizedTest
    @MethodSource("kems")
    void sizesMatchBouncyCastle(FrodoKemHpke kem, FrodoKEMParameters params, String kat) {
        FrodoKEMEngine engine = FrodoKEMEngine.getInstance(params);
        assertEquals(engine.getPublicKeySize(), kem.publicKeyLength());
        assertEquals(engine.getCipherTextSize(), kem.encapsulationLength());
        assertEquals(32, kem.privateKeyLength());
        assertSame(kem, HpkeKem.byId(kem.id()));
        assertTrue(params.isSalted(), "salted FrodoKEM (ISO draft), not eFrodoKEM");
    }

    @ParameterizedTest
    @MethodSource("kems")
    void keyGenerationFromSeedIsDeterministicAndPinned(FrodoKemHpke kem, FrodoKEMParameters params, String kat) throws Exception {
        byte[] pk = kem.publicKey(SEED);
        assertArrayEquals(pk, kem.publicKey(SEED.clone()));
        assertEquals(KATS.get(kat), sha256(pk), kem.name() + " public key of the fixed seed");
        byte[] other = SEED.clone();
        other[31] ^= 1;
        assertFalse(Arrays.equals(pk, kem.publicKey(other)));
    }

    @ParameterizedTest
    @MethodSource("kems")
    void encapsulationRoundTripAndImplicitRejection(FrodoKemHpke kem, FrodoKEMParameters params, String kat) {
        byte[] seed = new byte[32];
        RANDOM.nextBytes(seed);
        HpkeKem.Encapsulation e = kem.encapsulate(kem.publicKey(seed), RANDOM);
        assertEquals(kem.encapsulationLength(), e.encapsulation().length);
        assertArrayEquals(e.sharedSecret(), kem.decapsulate(e.encapsulation(), seed));
        // wrong key or modified ciphertext: FrodoKEM returns a pseudo-random secret instead of failing
        byte[] tampered = e.encapsulation().clone();
        tampered[100] ^= 1;
        assertFalse(Arrays.equals(e.sharedSecret(), kem.decapsulate(tampered, seed)));
        byte[] otherSeed = seed.clone();
        otherSeed[0] ^= 1;
        assertFalse(Arrays.equals(e.sharedSecret(), kem.decapsulate(e.encapsulation(), otherSeed)));
    }

    @Test
    void invalidLengthsAreRefused() {
        FrodoKemHpke kem = FrodoKemHpke.FRODO976_AES;
        assertThrows(IllegalArgumentException.class, () -> kem.publicKey(new byte[31]));
        assertThrows(IllegalArgumentException.class, () -> kem.encapsulate(new byte[100], RANDOM));
        assertThrows(IllegalArgumentException.class, () -> kem.decapsulate(new byte[15791], SEED));
        // a FrodoKEM-1344 public key is not accepted for FrodoKEM-976
        byte[] pk1344 = FrodoKemHpke.FRODO1344_AES.publicKey(SEED);
        assertThrows(IllegalArgumentException.class, () -> kem.encapsulate(pk1344, RANDOM));
    }

    @Test
    void joseAlgorithmsAreExperimentalKeyEncryptionOnly() throws Exception {
        long frodo = Arrays.stream(HpkeAlgorithm.values()).filter(HpkeAlgorithm::experimental).count();
        assertEquals(4, frodo);
        for (HpkeAlgorithm a : HpkeAlgorithm.values()) {
            assertEquals(a.kem() instanceof FrodoKemHpke, a.experimental(), a.jose());
            if (a.experimental()) {
                assertTrue(a.keyEncryption(), a.jose());
                assertTrue(a.jose().startsWith("HPKE-X-FRODO"), a.jose());
            }
        }
        // JWE round trip, and the encapsulated key dominates the size
        HpkeKeys.HpkePrivateKey key = HpkeKeys.generate(HpkeAlgorithm.HPKE_X_FRODO1344_SHAKE_KE, RANDOM);
        String jwe = HpkeJwe.encrypt("{}".getBytes(StandardCharsets.UTF_8), key.publicKey(), "k", "A256GCM", RANDOM);
        assertArrayEquals("{}".getBytes(StandardCharsets.UTF_8), HpkeJwe.decrypt(jwe, key).plaintext());
        assertTrue(jwe.length() > 21696 * 4 / 3, "ek header carries the 21696-byte encapsulation");
    }

    /** SHA-256 of the public key derived from SEED, recorded with BouncyCastle 1.86. */
    private static final java.util.Map<String, String> KATS = java.util.Map.of(
            "KAT_976_AES", "1be19886621dc701a58bcb6b5082d5aeb6a1484417f87d7bc6f3fb2bdfcc9fa4",
            "KAT_976_SHAKE", "972d55645201fa49b5fdc4311f9fa02d8f51cba7cf9cac73d77067438ee7b56b",
            "KAT_1344_AES", "9a3064a7dd332e05514c3ef51a7256eea126e1f00c1a58d31a038ac81844f4eb",
            "KAT_1344_SHAKE", "09221520735959404d4c03e8975fc7af0dbef44aae66262dce8318d337022de8");
}
