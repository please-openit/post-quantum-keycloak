package it.pleaseopen.keycloak.pqc.common;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;
import org.keycloak.util.JsonSerialization;

/**
 * Private AKP JWK (RFC 9964 §3, draft-ietf-cose-sphincs-plus §4): {@code {"kty":"AKP","alg":..,"pub":..,"priv":..}}, used to import keys.
 * The public key is always recomputed from "priv" and compared with "pub".
 */
public final class AkpJwk {

    private static final Base64.Decoder B64U_DEC = Base64.getUrlDecoder();
    private static final Base64.Encoder B64U_ENC = Base64.getUrlEncoder().withoutPadding();

    private final PqAlgorithm algorithm;
    private final byte[] priv;

    private AkpJwk(PqAlgorithm algorithm, byte[] priv) {
        this.algorithm = algorithm;
        this.priv = priv;
    }

    public PqAlgorithm algorithm() {
        return algorithm;
    }

    /** Raw "priv" value (ML-DSA: 32-byte seed; SLH-DSA: 4n-byte private key). */
    public byte[] priv() {
        return priv.clone();
    }

    public KeyPair keyPair() throws GeneralSecurityException {
        return PqKeyMaterial.keyPair(algorithm, priv);
    }

    public static AkpJwk parse(String json) throws GeneralSecurityException {
        JsonNode jwk;
        try {
            jwk = JsonSerialization.readValue(json, JsonNode.class);
        } catch (Exception e) {
            throw new GeneralSecurityException("Not a JSON object", e);
        }
        if (jwk == null || !jwk.isObject()) {
            throw new GeneralSecurityException("Not a JSON object");
        }
        if (!"AKP".equals(text(jwk, "kty"))) {
            throw new GeneralSecurityException("kty must be AKP");
        }
        String alg = text(jwk, "alg");
        PqAlgorithm algorithm = PqAlgorithm.fromJose(alg)
                .orElseThrow(() -> new GeneralSecurityException("Unsupported AKP alg " + alg));
        String priv = text(jwk, "priv");
        if (priv == null) {
            throw new GeneralSecurityException("Private AKP JWK requires 'priv'");
        }
        byte[] raw = decode("priv", priv);
        if (raw.length != algorithm.privateKeyLength()) {
            throw new GeneralSecurityException("'priv' must be " + algorithm.privateKeyLength() + " bytes for " + alg);
        }
        byte[] derivedPub = PqKeyMaterial.publicKey(algorithm, raw);
        String pub = text(jwk, "pub");
        if (pub != null && !MessageDigest.isEqual(derivedPub, decode("pub", pub))) {
            throw new GeneralSecurityException("'pub' does not match the public key derived from 'priv'");
        }
        return new AkpJwk(algorithm, raw);
    }

    public static AkpJwk of(PqAlgorithm algorithm, byte[] priv) throws GeneralSecurityException {
        if (priv.length != algorithm.privateKeyLength()) {
            throw new GeneralSecurityException("'priv' must be " + algorithm.privateKeyLength() + " bytes for " + algorithm.jose());
        }
        PqKeyMaterial.publicKey(algorithm, priv);
        return new AkpJwk(algorithm, priv.clone());
    }

    /** Private JWK serialisation (only used for key export by administrators and in tests). */
    public String toJson() throws GeneralSecurityException {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("kty", "AKP");
        m.put("alg", algorithm.jose());
        m.put("pub", B64U_ENC.encodeToString(PqKeyMaterial.publicKey(algorithm, priv)));
        m.put("priv", B64U_ENC.encodeToString(priv));
        try {
            return JsonSerialization.writeValueAsString(m);
        } catch (Exception e) {
            throw new GeneralSecurityException(e);
        }
    }

    private static String text(JsonNode n, String field) {
        JsonNode v = n.get(field);
        return v == null || v.isNull() ? null : v.asText();
    }

    private static byte[] decode(String member, String value) throws GeneralSecurityException {
        try {
            return B64U_DEC.decode(value);
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException("'" + member + "' is not base64url", e);
        }
    }
}
