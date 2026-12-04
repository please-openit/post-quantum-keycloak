package it.pleaseopen.keycloak.pqc.common;

import java.security.PublicKey;

import org.keycloak.jose.jwk.AKPKeyCodec;

/**
 * Teaches Keycloak's core (patch 0002) the AKP "pub" encoding of the algorithms it does not know natively: JWKS
 * publication, client JWK parsing and thumbprints. ML-DSA is left to the core.
 */
public class PqAkpKeyCodec implements AKPKeyCodec {

    @Override
    public boolean supports(String algorithm) {
        return PqAlgorithm.fromJose(algorithm).filter(a -> a.family() != PqAlgorithm.Family.ML_DSA).isPresent();
    }

    @Override
    public byte[] encodePublicKey(PublicKey publicKey, String algorithm) {
        PqAlgorithm alg = algorithm(algorithm);
        if (PqKeys.algorithmOf(publicKey).orElse(null) != alg) {
            throw new IllegalArgumentException("Public key is not a " + algorithm + " key");
        }
        return PqKeys.rawPublicKey(publicKey);
    }

    @Override
    public PublicKey decodePublicKey(byte[] pub, String algorithm) {
        try {
            return PqKeys.publicKeyFromRaw(algorithm(algorithm), pub);
        } catch (Exception e) {
            throw new IllegalArgumentException("Invalid " + algorithm + " public key", e);
        }
    }

    private static PqAlgorithm algorithm(String algorithm) {
        return PqAlgorithm.fromJose(algorithm).orElseThrow(() -> new IllegalArgumentException("Unsupported AKP algorithm " + algorithm));
    }
}
