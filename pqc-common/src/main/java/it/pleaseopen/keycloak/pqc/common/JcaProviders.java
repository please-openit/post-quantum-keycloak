package it.pleaseopen.keycloak.pqc.common;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Security;
import java.security.Signature;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * JCA provider selection following the project rule: the JDK first, BouncyCastle only for what the JDK lacks.
 * BouncyCastle is looked up among the installed providers (Keycloak registers it) and registered otherwise.
 */
public final class JcaProviders {

    private static final String BC = BouncyCastleProvider.PROVIDER_NAME;
    private static volatile Provider bouncyCastle;

    private JcaProviders() {
    }

    public static Provider bouncyCastle() {
        Provider p = bouncyCastle;
        if (p == null) {
            p = Security.getProvider(BC);
            if (p == null) {
                // Keycloak registers BouncyCastle at startup; outside Keycloak (tests, tools) register it the same way:
                // BC's composite generators look their component algorithms up through the installed "BC" provider.
                Security.addProvider(new BouncyCastleProvider());
                p = Security.getProvider(BC);
            }
            bouncyCastle = p;
        }
        return p;
    }

    /** Returns the first non-BouncyCastle provider offering the service, or BouncyCastle. */
    public static Provider preferred(String type, String algorithm) throws NoSuchAlgorithmException {
        for (Provider p : Security.getProviders()) {
            if (isBouncyCastle(p)) {
                continue;
            }
            if (p.getService(type, algorithm) != null) {
                return p;
            }
        }
        Provider bc = bouncyCastle();
        if (bc.getService(type, algorithm) != null) {
            return bc;
        }
        throw new NoSuchAlgorithmException(type + "." + algorithm + " is provided neither by the JDK nor by BouncyCastle");
    }

    public static Signature signature(String algorithm) throws GeneralSecurityException {
        return Signature.getInstance(algorithm, preferred("Signature", algorithm));
    }

    public static KeyFactory keyFactory(String algorithm) throws GeneralSecurityException {
        return KeyFactory.getInstance(algorithm, preferred("KeyFactory", algorithm));
    }

    private static boolean isBouncyCastle(Provider p) {
        return p.getName().startsWith("BC");
    }
}
