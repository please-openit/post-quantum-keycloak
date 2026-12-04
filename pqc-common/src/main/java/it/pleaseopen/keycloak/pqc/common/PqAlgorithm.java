package it.pleaseopen.keycloak.pqc.common;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

/**
 * Registry of the post-quantum JOSE algorithms handled by the providers. It is the single place where JOSE
 * identifiers, JCA names, OIDs and sizes are tied together, so that a draft revision only touches this file.
 */
public enum PqAlgorithm {

    // RFC 9964 (ML-DSA for JOSE and COSE): pure ML-DSA, empty context, "priv" = 32-byte seed.
    ML_DSA_44("ML-DSA-44", Family.ML_DSA, "ML-DSA-44", "2.16.840.1.101.3.4.3.17", 1312, 2420, 32, "SHA-256", true),
    ML_DSA_65("ML-DSA-65", Family.ML_DSA, "ML-DSA-65", "2.16.840.1.101.3.4.3.18", 1952, 3309, 32, "SHA-384", true),
    ML_DSA_87("ML-DSA-87", Family.ML_DSA, "ML-DSA-87", "2.16.840.1.101.3.4.3.19", 2592, 4627, 32, "SHA-512", true),

    // draft-ietf-cose-sphincs-plus-11: pure SLH-DSA, empty context, "pub" = PK.seed || PK.root,
    // "priv" = SK.seed || SK.prf || PK.seed || PK.root. OIDs from RFC 9909.
    SLH_DSA_SHA2_128S("SLH-DSA-SHA2-128s", Family.SLH_DSA, "SLH-DSA-SHA2-128S", "2.16.840.1.101.3.4.3.20", 32, 7856, 64, "SHA-256", true),
    SLH_DSA_SHAKE_128S("SLH-DSA-SHAKE-128s", Family.SLH_DSA, "SLH-DSA-SHAKE-128S", "2.16.840.1.101.3.4.3.26", 32, 7856, 64, "SHA-256", true),
    // Category 5 parameter sets: same construction, identifiers not registered by the draft (experimental).
    SLH_DSA_SHA2_256S("SLH-DSA-SHA2-256s", Family.SLH_DSA, "SLH-DSA-SHA2-256S", "2.16.840.1.101.3.4.3.24", 64, 29792, 128, "SHA-512", false),
    SLH_DSA_SHAKE_256S("SLH-DSA-SHAKE-256s", Family.SLH_DSA, "SLH-DSA-SHAKE-256S", "2.16.840.1.101.3.4.3.30", 64, 29792, 128, "SHA-512", false),
    SLH_DSA_SHAKE_256F("SLH-DSA-SHAKE-256f", Family.SLH_DSA, "SLH-DSA-SHAKE-256F", "2.16.840.1.101.3.4.3.31", 64, 49856, 128, "SHA-512", false),

    // draft-ietf-jose-pq-composite-sigs-07 (construction of RFC 10073, OIDs id-MLDSA*-*): "pub" = ML-DSA pk || trad pk
    // (uncompressed EC point or Ed25519 key), "priv" = ML-DSA seed || trad sk (RFC 5915 ECPrivateKey or Ed25519 seed).
    // signatureLength is the maximum: ECDSA signatures are DER-encoded.
    ML_DSA_44_ES256("ML-DSA-44-ES256", Family.COMPOSITE, "MLDSA44-ECDSA-P256-SHA256", "1.3.6.1.5.5.7.6.40", 1312 + 65, 2420 + 72, 32 + 51, "SHA-256", true),
    ML_DSA_65_ES256("ML-DSA-65-ES256", Family.COMPOSITE, "MLDSA65-ECDSA-P256-SHA512", "1.3.6.1.5.5.7.6.45", 1952 + 65, 3309 + 72, 32 + 51, "SHA-256", true),
    ML_DSA_65_ES384("ML-DSA-65-ES384", Family.COMPOSITE, "MLDSA65-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.46", 1952 + 97, 3309 + 104, 32 + 64, "SHA-384", true),
    ML_DSA_87_ES384("ML-DSA-87-ES384", Family.COMPOSITE, "MLDSA87-ECDSA-P384-SHA512", "1.3.6.1.5.5.7.6.49", 2592 + 97, 4627 + 104, 32 + 64, "SHA-384", true),
    ML_DSA_44_ED25519("ML-DSA-44-Ed25519", Family.COMPOSITE, "MLDSA44-Ed25519-SHA512", "1.3.6.1.5.5.7.6.39", 1312 + 32, 2420 + 64, 32 + 32, "SHA-512", true);

    public enum Family {
        ML_DSA("ML-DSA"),
        SLH_DSA("SLH-DSA"),
        /** Composite ML-DSA: the key factory is specific to each combination. */
        COMPOSITE(null);

        private final String keyAlgorithm;

        Family(String keyAlgorithm) {
            this.keyAlgorithm = keyAlgorithm;
        }

        /** JCA name of the {@link java.security.KeyFactory} shared by the family, {@code null} for composites. */
        public String keyAlgorithm() {
            return keyAlgorithm;
        }
    }

    private final String jose;
    private final Family family;
    private final String jcaName;
    private final String oid;
    private final int publicKeyLength;
    private final int signatureLength;
    private final int privateKeyLength;
    private final String tokenHashAlgorithm;
    private final boolean registered;

    PqAlgorithm(String jose, Family family, String jcaName, String oid, int publicKeyLength, int signatureLength,
                int privateKeyLength, String tokenHashAlgorithm, boolean registered) {
        this.jose = jose;
        this.family = family;
        this.jcaName = jcaName;
        this.oid = oid;
        this.publicKeyLength = publicKeyLength;
        this.signatureLength = signatureLength;
        this.privateKeyLength = privateKeyLength;
        this.tokenHashAlgorithm = tokenHashAlgorithm;
        this.registered = registered;
    }

    /** JOSE "alg" value, also the Keycloak provider id. */
    public String jose() {
        return jose;
    }

    public Family family() {
        return family;
    }

    /** JCA algorithm name for {@link java.security.Signature} and {@link java.security.KeyPairGenerator}. */
    public String jcaName() {
        return jcaName;
    }

    /** Object identifier of the key and signature algorithm (RFC 9881). */
    public String oid() {
        return oid;
    }

    /** Length in bytes of the raw public key (JWK "pub"). */
    public int publicKeyLength() {
        return publicKeyLength;
    }

    /** Exact signature length, or the maximum for composites (see {@link #fixedSignatureLength()}). */
    public int signatureLength() {
        return signatureLength;
    }

    public boolean fixedSignatureLength() {
        return family != Family.COMPOSITE;
    }

    /** JCA name of the {@link java.security.KeyFactory} for this algorithm's keys. */
    public String keyFactoryName() {
        return family.keyAlgorithm() != null ? family.keyAlgorithm() : jcaName;
    }

    /** Length in bytes of the private key as carried in JWK "priv" (ML-DSA: seed; SLH-DSA: 4n-byte key). */
    public int privateKeyLength() {
        return privateKeyLength;
    }

    /**
     * {@code true} when the JOSE identifier is defined by an RFC or IETF draft; {@code false} for the project's
     * experimental identifiers (state of the art, section 5.3).
     */
    public boolean registered() {
        return registered;
    }

    /**
     * Digest used for OIDC at_hash / c_hash / s_hash. OIDC Core ties these hashes to the hash of the JWS algorithm,
     * which pure ML-DSA and SLH-DSA do not have. The choice follows the security category: SHA-256 for categories
     * 1-2, SHA-384 for category 3, SHA-512 for category 5 (see docs/architecture/0007-ml-dsa-jose.md). Composites
     * use the hash of their classical component, as ES256 / ES384 / EdDSA tokens do (ADR 0009).
     */
    public String tokenHashAlgorithm() {
        return tokenHashAlgorithm;
    }

    public static Optional<PqAlgorithm> fromJose(String alg) {
        if (alg == null) {
            return Optional.empty();
        }
        for (PqAlgorithm a : values()) {
            if (a.jose.equals(alg)) {
                return Optional.of(a);
            }
        }
        return Optional.empty();
    }

    public static Optional<PqAlgorithm> fromOid(String oid) {
        for (PqAlgorithm a : values()) {
            if (a.oid.equals(oid)) {
                return Optional.of(a);
            }
        }
        return Optional.empty();
    }

    public static List<PqAlgorithm> ofFamily(Family family) {
        return Collections.unmodifiableList(Arrays.stream(values()).filter(a -> a.family == family).toList());
    }
}
