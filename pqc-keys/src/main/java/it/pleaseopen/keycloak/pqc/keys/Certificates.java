package it.pleaseopen.keycloak.pqc.keys;

import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;

import org.keycloak.common.crypto.CryptoIntegration;
import org.keycloak.common.util.PemUtils;
import org.keycloak.component.ComponentValidationException;

/** Self-signed certificates for post-quantum keys (x5c, SAML metadata), signed by the key itself (core patch 0005). */
final class Certificates {

    static final String CERTIFICATE_KEY = "certificate";

    private Certificates() {
    }

    static String selfSigned(KeyPair keyPair, String subject) {
        X509Certificate cert = CryptoIntegration.getProvider().getCertificateUtils().generateV1SelfSignedCertificate(keyPair, subject);
        return PemUtils.encodeCertificate(cert);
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
