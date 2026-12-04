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
    ML_DSA_44("ML-DSA-44", Family.ML_DSA, "ML-DSA-44", "2.16.840.1.101.3.4.3.17", 1312, 2420, 32, "SHA-256"),
    ML_DSA_65("ML-DSA-65", Family.ML_DSA, "ML-DSA-65", "2.16.840.1.101.3.4.3.18", 1952, 3309, 32, "SHA-384"),
    ML_DSA_87("ML-DSA-87", Family.ML_DSA, "ML-DSA-87", "2.16.840.1.101.3.4.3.19", 2592, 4627, 32, "SHA-512");

    public enum Family {
        ML_DSA
    }

    private final String jose;
    private final Family family;
    private final String jcaName;
    private final String oid;
    private final int publicKeyLength;
    private final int signatureLength;
    private final int privateSeedLength;
    private final String tokenHashAlgorithm;

    PqAlgorithm(String jose, Family family, String jcaName, String oid, int publicKeyLength, int signatureLength,
                int privateSeedLength, String tokenHashAlgorithm) {
        this.jose = jose;
        this.family = family;
        this.jcaName = jcaName;
        this.oid = oid;
        this.publicKeyLength = publicKeyLength;
        this.signatureLength = signatureLength;
        this.privateSeedLength = privateSeedLength;
        this.tokenHashAlgorithm = tokenHashAlgorithm;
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

    public int signatureLength() {
        return signatureLength;
    }

    /** Length in bytes of the private key as carried in JWK "priv" (the seed). */
    public int privateSeedLength() {
        return privateSeedLength;
    }

    /**
     * Digest used for OIDC at_hash / c_hash / s_hash. OIDC Core ties these hashes to the hash of the JWS algorithm,
     * which pure ML-DSA does not have. The choice follows the security category: SHA-256 for category 2,
     * SHA-384 for category 3, SHA-512 for category 5 (see docs/architecture/0007-ml-dsa-jose.md).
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
