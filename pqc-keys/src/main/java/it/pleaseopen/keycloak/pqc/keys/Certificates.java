package it.pleaseopen.keycloak.pqc.keys;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

import it.pleaseopen.keycloak.pqc.common.JcaProviders;
import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.X500NameBuilder;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v1CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.keycloak.common.util.PemUtils;
import org.keycloak.component.ComponentValidationException;

/**
 * Self-signed certificates for post-quantum keys (x5c, SAML metadata), signed by the key itself with the signature
 * algorithm of the key (ML-DSA, SLH-DSA or composite): BouncyCastle PKIX, RFC 9881 / 9909 / 10073 encodings.
 * Same shape as Keycloak's realm certificates: X.509 v1, subject = issuer = CN=&lt;realm&gt;, 10 years.
 */
final class Certificates {

    static final String CERTIFICATE_KEY = "certificate";
    private static final Duration VALIDITY = Duration.ofDays(3650);
    private static final SecureRandom RANDOM = new SecureRandom();

    private Certificates() {
    }

    static String selfSigned(PqAlgorithm alg, KeyPair keyPair, String subject) {
        try {
            X500Name name = new X500NameBuilder(BCStyle.INSTANCE).addRDN(BCStyle.CN, subject).build();
            Instant now = Instant.now();
            JcaX509v1CertificateBuilder builder = new JcaX509v1CertificateBuilder(name, new BigInteger(64, RANDOM).abs().add(BigInteger.ONE),
                    Date.from(now.minus(Duration.ofMinutes(5))), Date.from(now.plus(VALIDITY)), name, keyPair.getPublic());
            JcaContentSignerBuilder signer = new JcaContentSignerBuilder(alg.jcaName()).setProvider(JcaProviders.bouncyCastle());
            X509Certificate cert = new JcaX509CertificateConverter().setProvider(JcaProviders.bouncyCastle())
                    .getCertificate(builder.build(signer.build(bcPrivateKey(alg, keyPair))));
            return PemUtils.encodeCertificate(cert);
        } catch (Exception e) {
            throw new ComponentValidationException("Failed to create a self-signed " + alg.jose() + " certificate", e);
        }
    }

    /** BouncyCastle's content signers need a BC key object: re-import JDK keys (ML-DSA) through BC's key factory. */
    private static java.security.PrivateKey bcPrivateKey(PqAlgorithm alg, KeyPair keyPair) throws Exception {
        if (keyPair.getPrivate().getClass().getName().startsWith("org.bouncycastle")) {
            return keyPair.getPrivate();
        }
        return java.security.KeyFactory.getInstance(alg.keyFactoryName(), JcaProviders.bouncyCastle())
                .generatePrivate(new java.security.spec.PKCS8EncodedKeySpec(keyPair.getPrivate().getEncoded()));
    }

    static X509Certificate parse(String pem) {
        return pem == null || pem.isBlank() ? null : PemUtils.decodeCertificate(pem);
    }

    static void requireMatchingKey(X509Certificate cert, KeyPair keyPair) {
        if (!MessageDigest.isEqual(cert.getPublicKey().getEncoded(), keyPair.getPublic().getEncoded())) {
            throw new ComponentValidationException("Certificate public key does not match the private key");
        }
    }
}
