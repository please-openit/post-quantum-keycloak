package it.pleaseopen.keycloak.pqc.common.hpke;

import java.util.Arrays;
import java.util.Optional;

/**
 * JOSE HPKE algorithms with post-quantum KEMs (draft-ietf-jose-hpke-pq-pqt-02), integrated and Key Encryption
 * ("-KE") variants, plus experimental FrodoKEM ones under private identifiers. All use the one-stage SHAKE256 KDF and AES-256-GCM.
 */
public enum HpkeAlgorithm {
    HPKE_8("HPKE-8", QsfHybridKem.MLKEM768_P256),
    HPKE_8_KE("HPKE-8-KE", QsfHybridKem.MLKEM768_P256),
    HPKE_9("HPKE-9", XWingHpke.INSTANCE),
    HPKE_9_KE("HPKE-9-KE", XWingHpke.INSTANCE),
    HPKE_10("HPKE-10", QsfHybridKem.MLKEM1024_P384),
    HPKE_10_KE("HPKE-10-KE", QsfHybridKem.MLKEM1024_P384),
    HPKE_12("HPKE-12", MlKemHpke.ML_KEM_768),
    HPKE_12_KE("HPKE-12-KE", MlKemHpke.ML_KEM_768),
    HPKE_13("HPKE-13", MlKemHpke.ML_KEM_1024),
    HPKE_13_KE("HPKE-13-KE", MlKemHpke.ML_KEM_1024),
    /*
     * Experimental, private identifiers (no IETF registration): FrodoKEM, plain LWE, as the conservative alternative to
     * structured lattices. Key Encryption only; same KDF (SHAKE256) and AEAD (AES-256-GCM) as the registered ones.
     */
    HPKE_X_FRODO976_AES_KE("HPKE-X-FRODO976-AES-KE", FrodoKemHpke.FRODO976_AES),
    HPKE_X_FRODO976_SHAKE_KE("HPKE-X-FRODO976-SHAKE-KE", FrodoKemHpke.FRODO976_SHAKE),
    HPKE_X_FRODO1344_AES_KE("HPKE-X-FRODO1344-AES-KE", FrodoKemHpke.FRODO1344_AES),
    HPKE_X_FRODO1344_SHAKE_KE("HPKE-X-FRODO1344-SHAKE-KE", FrodoKemHpke.FRODO1344_SHAKE);

    /** Project default: ML-KEM-1024 + P-384, Key Encryption (usable for ID tokens, userinfo, JARM, request objects). */
    public static final HpkeAlgorithm DEFAULT = HPKE_10_KE;

    private final String jose;
    private final HpkeKem kem;

    HpkeAlgorithm(String jose, HpkeKem kem) {
        this.jose = jose;
        this.kem = kem;
    }

    public String jose() {
        return jose;
    }

    public HpkeKem kem() {
        return kem;
    }

    public boolean keyEncryption() {
        return jose.endsWith("-KE");
    }

    /** Whether the identifier is private to this project (not interoperable). */
    public boolean experimental() {
        return jose.startsWith("HPKE-X-");
    }

    public Hpke hpke() {
        return new Hpke(kem, Hpke.Kdf.SHAKE256, Hpke.Aead.AES_256_GCM);
    }

    public static Optional<HpkeAlgorithm> fromJose(String alg) {
        return Arrays.stream(values()).filter(a -> a.jose.equals(alg)).findFirst();
    }

    public static HpkeAlgorithm[] keyEncryptionAlgorithms() {
        return Arrays.stream(values()).filter(HpkeAlgorithm::keyEncryption).toArray(HpkeAlgorithm[]::new);
    }
}
