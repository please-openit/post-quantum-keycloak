package it.pleaseopen.keycloak.pqc.common.hpke;

import java.security.PublicKey;

import org.keycloak.jose.jwk.AKPKeyCodec;

/** AKP "pub" encoding of HPKE keys (draft-ietf-jose-hpke-pq-pqt-02 Section 4): the HPKE public key serialization. */
public class HpkeAkpKeyCodec implements AKPKeyCodec {

    @Override
    public boolean supports(String algorithm) {
        return HpkeAlgorithm.fromJose(algorithm).isPresent();
    }

    @Override
    public byte[] encodePublicKey(PublicKey publicKey, String algorithm) {
        if (!(publicKey instanceof HpkeKeys.HpkePublicKey k) || !k.getAlgorithm().equals(algorithm)) {
            throw new IllegalArgumentException("Public key is not a " + algorithm + " key");
        }
        return k.getEncoded();
    }

    @Override
    public PublicKey decodePublicKey(byte[] pub, String algorithm) {
        HpkeAlgorithm alg = HpkeAlgorithm.fromJose(algorithm)
                .orElseThrow(() -> new IllegalArgumentException("Unsupported AKP algorithm " + algorithm));
        return new HpkeKeys.HpkePublicKey(alg, pub);
    }
}
