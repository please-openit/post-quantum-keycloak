package it.pleaseopen.keycloak.pqc.keys;

import java.security.KeyPair;
import java.security.cert.X509Certificate;

import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import org.keycloak.component.ComponentModel;
import org.keycloak.crypto.KeyStatus;
import org.keycloak.crypto.KeyType;
import org.keycloak.crypto.KeyUse;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.jose.jwk.JWK;
import org.keycloak.jose.jwk.JWKBuilder;
import org.keycloak.keys.Attributes;
import org.keycloak.util.JWKSUtils;

/** Builds the {@link KeyWrapper} published by the post-quantum key providers. */
final class PqKeyWrappers {

    private PqKeyWrappers() {
    }

    static KeyWrapper signingKey(ComponentModel model, PqAlgorithm alg, KeyPair keyPair, X509Certificate certificate) {
        KeyWrapper key = new KeyWrapper();
        key.setProviderId(model.getId());
        key.setProviderPriority(model.get(Attributes.PRIORITY_KEY, 0L));
        key.setUse(KeyUse.SIG);
        key.setType(KeyType.AKP);
        key.setAlgorithm(alg.jose());
        key.setStatus(KeyStatus.from(model.get(Attributes.ACTIVE_KEY, true), model.get(Attributes.ENABLED_KEY, true)));
        key.setPublicKey(keyPair.getPublic());
        key.setPrivateKey(keyPair.getPrivate());
        key.setKid(thumbprint(alg, keyPair));
        if (certificate != null) {
            key.setCertificate(certificate);
        }
        return key;
    }

    /** kid = RFC 7638 thumbprint over the RFC 9964 required members (alg, kty, pub). */
    static String thumbprint(PqAlgorithm alg, KeyPair keyPair) {
        JWK jwk = JWKBuilder.create().algorithm(alg.jose()).akp(keyPair.getPublic(), KeyUse.SIG);
        return JWKSUtils.computeThumbprint(jwk);
    }
}
