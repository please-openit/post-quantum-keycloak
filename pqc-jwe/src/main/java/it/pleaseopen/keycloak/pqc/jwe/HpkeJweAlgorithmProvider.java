package it.pleaseopen.keycloak.pqc.jwe;

import java.security.Key;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import org.keycloak.jose.jwe.JWEHeader;
import org.keycloak.jose.jwe.JWEHeader.JWEHeaderBuilder;
import org.keycloak.jose.jwe.JWEKeyStorage;
import org.keycloak.jose.jwe.alg.JWEAlgorithmProvider;
import org.keycloak.jose.jwe.enc.JWEEncryptionProvider;

import it.pleaseopen.keycloak.pqc.common.hpke.Hpke;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeAlgorithm;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeJwe;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeKeys;

/**
 * JWE HPKE Key Encryption (draft-ietf-jose-hpke-encrypt-22 Section 6) for Keycloak's JWE classes: the CEK is sealed
 * with HPKE (info = Recipient_structure(enc), empty aad), the encapsulated secret goes in the "ek" header parameter
 * (patch 0003 keeps it in the protected header, hence under the content AEAD), the HPKE ciphertext is the JWE
 * Encrypted Key.
 */
public class HpkeJweAlgorithmProvider implements JWEAlgorithmProvider {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    private final HpkeAlgorithm algorithm;

    public HpkeJweAlgorithmProvider(HpkeAlgorithm algorithm) {
        if (!algorithm.keyEncryption()) {
            throw new IllegalArgumentException("Keycloak's JWE model only supports the Key Encryption (-KE) HPKE algorithms");
        }
        this.algorithm = algorithm;
    }

    public HpkeAlgorithm algorithm() {
        return algorithm;
    }

    @Override
    public byte[] encodeCek(JWEEncryptionProvider encryptionProvider, JWEKeyStorage keyStorage, Key encryptionKey,
                            JWEHeaderBuilder headerBuilder) throws Exception {
        if (!(encryptionKey instanceof HpkeKeys.HpkePublicKey pk) || pk.hpkeAlgorithm() != algorithm) {
            throw new IllegalArgumentException("Encryption key is not a " + algorithm.jose() + " public key");
        }
        String enc = headerBuilder.build().getEncryptionAlgorithm();
        if (enc == null) {
            throw new IllegalArgumentException("JWE \"enc\" is required with " + algorithm.jose());
        }
        byte[] cek = keyStorage.getCekBytes();
        Hpke.Sealed sealed = algorithm.hpke().seal(pk.getEncoded(), HpkeJwe.recipientStructure(enc), new byte[0], cek, RANDOM);
        headerBuilder.otherClaim(JWEHeader.ENCAPSULATED_KEY, B64.encodeToString(sealed.encapsulation()));
        return sealed.ciphertext();
    }

    @Override
    public byte[] decodeCek(byte[] encodedCek, Key decryptionKey, JWEHeader header, JWEEncryptionProvider encryptionProvider) throws Exception {
        if (!algorithm.jose().equals(header.getRawAlgorithm())) {
            throw new IllegalArgumentException("JWE alg " + header.getRawAlgorithm() + " is not " + algorithm.jose());
        }
        if (!(decryptionKey instanceof HpkeKeys.HpkePrivateKey sk) || sk.hpkeAlgorithm() != algorithm) {
            throw new IllegalArgumentException("Decryption key is not a " + algorithm.jose() + " private key");
        }
        String ek = header.getOtherClaimAsString(JWEHeader.ENCAPSULATED_KEY);
        String enc = header.getEncryptionAlgorithm();
        if (ek == null || enc == null) {
            throw new IllegalArgumentException(algorithm.jose() + " requires the \"ek\" and \"enc\" header parameters");
        }
        byte[] seed = sk.seed();
        try {
            byte[] cek = algorithm.hpke().open(B64D.decode(ek), seed, HpkeJwe.recipientStructure(enc), new byte[0], encodedCek);
            if (cek.length != encryptionProvider.getExpectedCEKLength()) {
                throw new IllegalArgumentException("CEK length " + cek.length + " does not match " + enc);
            }
            return cek;
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }
}
