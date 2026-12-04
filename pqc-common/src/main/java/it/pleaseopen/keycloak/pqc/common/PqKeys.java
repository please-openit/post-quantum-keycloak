package it.pleaseopen.keycloak.pqc.common;

import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Optional;

import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

/** Encoding helpers shared by all post-quantum key families. */
public final class PqKeys {

    private PqKeys() {
    }

    /** Raw public key bytes (JWK "pub"): the content of the SPKI BIT STRING. */
    public static byte[] rawPublicKey(PublicKey key) {
        return SubjectPublicKeyInfo.getInstance(key.getEncoded()).getPublicKeyData().getOctets();
    }

    /** Algorithm OID found in the X.509 / PKCS#8 encoding of the key. */
    public static String oidOf(Key key) {
        byte[] encoded = key.getEncoded();
        if (encoded == null) {
            throw new IllegalArgumentException("Key has no encoding: " + key.getAlgorithm());
        }
        if (key instanceof PublicKey) {
            return SubjectPublicKeyInfo.getInstance(encoded).getAlgorithm().getAlgorithm().getId();
        }
        return PrivateKeyInfo.getInstance(encoded).getPrivateKeyAlgorithm().getAlgorithm().getId();
    }

    /** The registered algorithm of a key, read from its encoding (never from the caller's claim). */
    public static Optional<PqAlgorithm> algorithmOf(Key key) {
        try {
            return PqAlgorithm.fromOid(oidOf(key));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    /**
     * Ensures that the key belongs to the expected algorithm. Guards against using an ML-DSA-44 key under an
     * "ML-DSA-87" header (or any key of another family) when keys are looked up by kid only.
     */
    public static void requireAlgorithm(Key key, PqAlgorithm expected) throws GeneralSecurityException {
        Optional<PqAlgorithm> actual = algorithmOf(key);
        if (actual.isEmpty() || actual.get() != expected) {
            throw new GeneralSecurityException("Key algorithm " + actual.map(PqAlgorithm::jose).orElse(key.getAlgorithm())
                    + " does not match " + expected.jose());
        }
    }

    public static PublicKey publicKeyFromRaw(PqAlgorithm alg, byte[] raw) throws GeneralSecurityException {
        if (raw.length != alg.publicKeyLength()) {
            throw new GeneralSecurityException("Invalid " + alg.jose() + " public key length " + raw.length);
        }
        return JcaProviders.keyFactory(alg.family().keyAlgorithm())
                .generatePublic(new java.security.spec.X509EncodedKeySpec(Der.subjectPublicKeyInfo(alg.oid(), raw)));
    }

    static PrivateKey privateKeyFromPkcs8(PqAlgorithm alg, byte[] pkcs8) throws GeneralSecurityException {
        return JcaProviders.keyFactory(alg.family().keyAlgorithm()).generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(pkcs8));
    }
}
