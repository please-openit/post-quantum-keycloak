package it.pleaseopen.keycloak.pqc.common.hpke;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Compact JWE with HPKE (draft-ietf-jose-hpke-encrypt-22), both modes, for Java clients and tests. Keycloak itself
 * goes through its own JWE classes and {@code pqc-jwe}; both share {@link #recipientStructure}.
 *
 * <ul>
 *   <li>Integrated: JWE Encrypted Key = encapsulated secret, ciphertext = HPKE Seal(info = "", aad = ASCII(protected
 *   header)), empty IV and tag, no "enc".</li>
 *   <li>Key Encryption: "ek" = encapsulated secret, JWE Encrypted Key = HPKE Seal(info = Recipient_structure,
 *   aad = "", CEK), content encrypted with "enc" (AES-GCM) and AAD = ASCII(protected header).</li>
 * </ul>
 */
public final class HpkeJwe {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64D = Base64.getUrlDecoder();

    private HpkeJwe() {
    }

    /** Recipient_structure = "JOSE-HPKE rcpt" || 0xFF || enc || 0xFF || recipient_extra_info (empty). */
    public static byte[] recipientStructure(String contentEncryptionAlg) {
        return MlKemHpke.concat("JOSE-HPKE rcpt".getBytes(StandardCharsets.US_ASCII), new byte[] { (byte) 0xff },
                contentEncryptionAlg.getBytes(StandardCharsets.US_ASCII), new byte[] { (byte) 0xff });
    }

    public static int cekLength(String enc) {
        switch (enc) {
            case "A128GCM":
                return 16;
            case "A192GCM":
                return 24;
            case "A256GCM":
                return 32;
            default:
                throw new IllegalArgumentException("Unsupported content encryption " + enc + " (AES-GCM only)");
        }
    }

    public record Decrypted(Map<String, Object> header, byte[] plaintext) {
    }

    public static String encrypt(byte[] plaintext, HpkeKeys.HpkePublicKey recipient, String kid, String enc, SecureRandom random) {
        HpkeAlgorithm alg = recipient.hpkeAlgorithm();
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", alg.jose());
        if (kid != null) {
            header.put("kid", kid);
        }
        try {
            if (!alg.keyEncryption()) {
                // the protected header is the HPKE aad, so it must be final before sealing: the encapsulation goes in
                // the JWE Encrypted Key, not in the header
                String h = B64.encodeToString(MAPPER.writeValueAsBytes(header));
                Hpke.Sealed s = alg.hpke().seal(recipient.getEncoded(), new byte[0], h.getBytes(StandardCharsets.US_ASCII), plaintext, random);
                return h + "." + B64.encodeToString(s.encapsulation()) + ".." + B64.encodeToString(s.ciphertext()) + ".";
            }
            byte[] cek = new byte[cekLength(enc)];
            random.nextBytes(cek);
            Hpke.Sealed s = alg.hpke().seal(recipient.getEncoded(), recipientStructure(enc), new byte[0], cek, random);
            header.put("enc", enc);
            header.put("ek", B64.encodeToString(s.encapsulation()));
            String h = B64.encodeToString(MAPPER.writeValueAsBytes(header));
            byte[] iv = new byte[12];
            random.nextBytes(iv);
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(128, iv));
            c.updateAAD(h.getBytes(StandardCharsets.US_ASCII));
            byte[] out = c.doFinal(plaintext);
            int ctLen = out.length - 16;
            return h + "." + B64.encodeToString(s.ciphertext()) + "." + B64.encodeToString(iv) + "."
                    + B64.encodeToString(java.util.Arrays.copyOf(out, ctLen)) + "."
                    + B64.encodeToString(java.util.Arrays.copyOfRange(out, ctLen, out.length));
        } catch (Exception e) {
            throw new IllegalStateException("HPKE JWE encryption failed", e);
        }
    }

    @SuppressWarnings("unchecked")
    public static Decrypted decrypt(String compact, HpkeKeys.HpkePrivateKey key) throws GeneralSecurityException {
        String[] parts = compact.split("\\.", -1);
        if (parts.length != 5) {
            throw new GeneralSecurityException("Not a compact JWE");
        }
        Map<String, Object> header;
        try {
            header = MAPPER.readValue(B64D.decode(parts[0]), Map.class);
        } catch (Exception e) {
            throw new GeneralSecurityException("Invalid JWE header", e);
        }
        String algName = (String) header.get("alg");
        HpkeAlgorithm alg = HpkeAlgorithm.fromJose(algName).orElseThrow(() -> new GeneralSecurityException("Not an HPKE alg: " + algName));
        if (alg != key.hpkeAlgorithm()) {
            throw new GeneralSecurityException("Key is for " + key.getAlgorithm() + ", JWE uses " + algName);
        }
        byte[] aad = parts[0].getBytes(StandardCharsets.US_ASCII);
        byte[] seed = key.seed();
        try {
            if (!alg.keyEncryption()) {
                if (header.containsKey("enc") || header.containsKey("ek") || !parts[2].isEmpty() || !parts[4].isEmpty()) {
                    throw new GeneralSecurityException("Integrated encryption: no \"enc\", no \"ek\", empty IV and tag");
                }
                return new Decrypted(header, alg.hpke().open(B64D.decode(parts[1]), seed, new byte[0], aad, B64D.decode(parts[3])));
            }
            Object enc = header.get("enc");
            Object ek = header.get("ek");
            if (!(enc instanceof String) || !(ek instanceof String)) {
                throw new GeneralSecurityException("Key Encryption requires \"enc\" and \"ek\"");
            }
            byte[] cek = alg.hpke().open(B64D.decode((String) ek), seed, recipientStructure((String) enc), new byte[0], B64D.decode(parts[1]));
            if (cek.length != cekLength((String) enc)) {
                throw new GeneralSecurityException("CEK length does not match " + enc);
            }
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(128, B64D.decode(parts[2])));
            c.updateAAD(aad);
            return new Decrypted(header, c.doFinal(MlKemHpke.concat(B64D.decode(parts[3]), B64D.decode(parts[4]))));
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException("Invalid JWE: " + e.getMessage(), e);
        } finally {
            java.util.Arrays.fill(seed, (byte) 0);
        }
    }
}
