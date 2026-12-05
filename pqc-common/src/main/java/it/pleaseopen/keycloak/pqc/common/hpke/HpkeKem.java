package it.pleaseopen.keycloak.pqc.common.hpke;

import java.security.SecureRandom;

/**
 * KEM as used by HPKE (draft-ietf-hpke-pq-05): the private key is a seed, re-expanded on every use; public keys,
 * private keys and encapsulations are byte strings (SerializePublicKey and friends are the identity).
 */
public interface HpkeKem {

    /** HPKE kem_id. */
    int id();

    String name();

    /** Length of the private key seed (Nsk). */
    int privateKeyLength();

    /** Length of the public key (Npk). */
    int publicKeyLength();

    /** Length of the encapsulated secret (Nenc). */
    int encapsulationLength();

    /** Public key of the seed (KeyGen from the seed, SerializePublicKey). */
    byte[] publicKey(byte[] seed);

    Encapsulation encapsulate(byte[] publicKey, SecureRandom random);

    byte[] decapsulate(byte[] encapsulation, byte[] seed);

    record Encapsulation(byte[] encapsulation, byte[] sharedSecret) {
    }

    static void checkLength(byte[] value, int expected, String what) {
        if (value == null || value.length != expected) {
            throw new IllegalArgumentException(what + " must be " + expected + " bytes, got " + (value == null ? "null" : value.length));
        }
    }

    static HpkeKem byId(int kemId) {
        switch (kemId) {
            case MlKemHpke.ML_KEM_768_ID:
                return MlKemHpke.ML_KEM_768;
            case MlKemHpke.ML_KEM_1024_ID:
                return MlKemHpke.ML_KEM_1024;
            case QsfHybridKem.MLKEM768_P256_ID:
                return QsfHybridKem.MLKEM768_P256;
            case QsfHybridKem.MLKEM1024_P384_ID:
                return QsfHybridKem.MLKEM1024_P384;
            case XWingHpke.ID:
                return XWingHpke.INSTANCE;
            case FrodoKemHpke.FRODO976_AES_ID:
                return FrodoKemHpke.FRODO976_AES;
            case FrodoKemHpke.FRODO976_SHAKE_ID:
                return FrodoKemHpke.FRODO976_SHAKE;
            case FrodoKemHpke.FRODO1344_AES_ID:
                return FrodoKemHpke.FRODO1344_AES;
            case FrodoKemHpke.FRODO1344_SHAKE_ID:
                return FrodoKemHpke.FRODO1344_SHAKE;
            default:
                throw new IllegalArgumentException("Unsupported HPKE KEM 0x" + Integer.toHexString(kemId));
        }
    }
}
