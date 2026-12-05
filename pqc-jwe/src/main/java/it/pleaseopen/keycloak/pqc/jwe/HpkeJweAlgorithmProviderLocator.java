package it.pleaseopen.keycloak.pqc.jwe;

import org.keycloak.jose.jwe.alg.JWEAlgorithmProvider;
import org.keycloak.jose.jwe.alg.JWEAlgorithmProviderLocator;

import it.pleaseopen.keycloak.pqc.common.hpke.HpkeAlgorithm;

/**
 * Makes the HPKE Key Encryption algorithms available to {@code JWE.verifyAndDecodeJwe()} (patch 0003), the path
 * Keycloak uses to decrypt request objects and other JWEs addressed to the realm. Integrated-mode algorithms are not
 * returned: Keycloak's JWE model always has an "enc".
 */
public class HpkeJweAlgorithmProviderLocator implements JWEAlgorithmProviderLocator {

    @Override
    public JWEAlgorithmProvider getAlgorithmProvider(String algorithm) {
        return HpkeAlgorithm.fromJose(algorithm).filter(HpkeAlgorithm::keyEncryption).map(HpkeJweAlgorithmProvider::new).orElse(null);
    }
}
