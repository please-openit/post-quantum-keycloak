package it.pleaseopen.keycloak.pqc.jwe;

import org.keycloak.crypto.CekManagementProvider;
import org.keycloak.crypto.CekManagementProviderFactory;
import org.keycloak.jose.jwe.alg.JWEAlgorithmProvider;
import org.keycloak.models.KeycloakSession;

import it.pleaseopen.keycloak.pqc.common.hpke.HpkeAlgorithm;

/**
 * Registers each HPKE Key Encryption algorithm as a JWE "alg" (id = JOSE name): it then appears in the admin console
 * lists (ID token, userinfo, authorization response and request object encryption) and in the discovery document.
 */
public abstract class HpkeCekManagementProviderFactory implements CekManagementProviderFactory {

    private final HpkeAlgorithm algorithm;

    protected HpkeCekManagementProviderFactory(HpkeAlgorithm algorithm) {
        this.algorithm = algorithm;
    }

    @Override
    public String getId() {
        return algorithm.jose();
    }

    @Override
    public CekManagementProvider create(KeycloakSession session) {
        JWEAlgorithmProvider provider = new HpkeJweAlgorithmProvider(algorithm);
        return () -> provider;
    }

    public static class Hpke8Ke extends HpkeCekManagementProviderFactory {
        public Hpke8Ke() {
            super(HpkeAlgorithm.HPKE_8_KE);
        }
    }

    public static class Hpke9Ke extends HpkeCekManagementProviderFactory {
        public Hpke9Ke() {
            super(HpkeAlgorithm.HPKE_9_KE);
        }
    }

    public static class Hpke10Ke extends HpkeCekManagementProviderFactory {
        public Hpke10Ke() {
            super(HpkeAlgorithm.HPKE_10_KE);
        }
    }

    public static class Hpke12Ke extends HpkeCekManagementProviderFactory {
        public Hpke12Ke() {
            super(HpkeAlgorithm.HPKE_12_KE);
        }
    }

    public static class Hpke13Ke extends HpkeCekManagementProviderFactory {
        public Hpke13Ke() {
            super(HpkeAlgorithm.HPKE_13_KE);
        }
    }
}
