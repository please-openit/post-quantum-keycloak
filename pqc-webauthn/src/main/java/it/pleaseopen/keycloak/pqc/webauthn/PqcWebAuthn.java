package it.pleaseopen.keycloak.pqc.webauthn;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.Iterator;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.cbor.CBORFactory;

import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import it.pleaseopen.keycloak.pqc.common.PqKeys;
import it.pleaseopen.keycloak.pqc.common.PqSignatures;

/**
 * WebAuthn Level 3 registration and authentication ceremonies (relying party side) for ML-DSA credentials, written
 * from the specification because Keycloak's webauthn4j 0.30 does not know the ML-DSA COSE algorithms (ADR 0003).
 *
 * <p>Only what post-quantum passkeys need is supported: COSE keys of type AKP (draft-ietf-cose-dilithium: kty 7,
 * alg -48/-49/-50, public key in label -1), attestation formats {@code none} and {@code packed} self-attestation
 * (no certificate chain: there is no ML-DSA attestation PKI yet). Signatures are pure ML-DSA with an empty context,
 * verified by the JDK. Every check of WebAuthn §7.1 / §7.2 that applies to these formats is implemented; the class
 * has no Keycloak dependency so that the checks are unit tested one by one.</p>
 */
public final class PqcWebAuthn {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final ObjectMapper CBOR = new ObjectMapper(new CBORFactory());
    private static final Base64.Decoder B64URL = Base64.getUrlDecoder();

    static final int FLAG_UP = 0x01;
    static final int FLAG_UV = 0x04;
    static final int FLAG_BE = 0x08;
    static final int FLAG_BS = 0x10;
    static final int FLAG_AT = 0x40;
    static final int FLAG_ED = 0x80;

    /** COSE kty "AKP" (algorithm key pair, draft-ietf-cose-dilithium). */
    static final int COSE_KTY_AKP = 7;

    private PqcWebAuthn() {
    }

    /** ML-DSA COSE algorithms (draft-ietf-cose-dilithium). */
    public enum CoseAlgorithm {
        ML_DSA_44(-48, PqAlgorithm.ML_DSA_44),
        ML_DSA_65(-49, PqAlgorithm.ML_DSA_65),
        ML_DSA_87(-50, PqAlgorithm.ML_DSA_87);

        private final int id;
        private final PqAlgorithm algorithm;

        CoseAlgorithm(int id, PqAlgorithm algorithm) {
            this.id = id;
            this.algorithm = algorithm;
        }

        public int id() {
            return id;
        }

        public PqAlgorithm algorithm() {
            return algorithm;
        }

        public static Optional<CoseAlgorithm> fromId(int id) {
            return Arrays.stream(values()).filter(a -> a.id == id).findFirst();
        }
    }

    /**
     * @param id the RP ID (a registrable domain suffix of the origin's host)
     * @param origins the exact origins ({@code scheme://host[:port]}) accepted in clientDataJSON
     */
    public record RelyingParty(String id, Set<String> origins, boolean userVerificationRequired) {
    }

    public record AuthenticatorData(byte[] raw, byte[] rpIdHash, int flags, long signCount, byte[] aaguid,
                                    byte[] credentialId, byte[] credentialPublicKey) {
        public boolean has(int flag) {
            return (flags & flag) != 0;
        }
    }

    public record Registration(byte[] credentialId, CoseAlgorithm algorithm, byte[] publicKey, long signCount,
                               String format, byte[] aaguid, boolean userVerified, boolean backupEligible) {
    }

    /** A refused ceremony; {@link #reason()} is a stable code for logs, events and tests. */
    public static final class VerificationException extends Exception {
        private static final long serialVersionUID = 1L;
        private final String reason;

        VerificationException(String reason, String message) {
            super(reason + ": " + message);
            this.reason = reason;
        }

        public String reason() {
            return reason;
        }
    }

    /** WebAuthn §7.1: verifies a registration and returns the credential to store. */
    public static Registration verifyRegistration(RelyingParty rp, byte[] challenge, byte[] clientDataJson,
                                                  byte[] attestationObject, Set<CoseAlgorithm> allowed) throws VerificationException {
        verifyClientData(rp, "webauthn.create", challenge, clientDataJson);

        JsonNode att = cbor(attestationObject, "attestationObject");
        String fmt = att.path("fmt").asText(null);
        JsonNode attStmt = att.get("attStmt");
        JsonNode authDataNode = att.get("authData");
        if (fmt == null || attStmt == null || !attStmt.isObject() || authDataNode == null || !authDataNode.isBinary()) {
            throw new VerificationException("malformed_attestation", "fmt, attStmt and authData are required");
        }
        byte[] authDataBytes = binary(authDataNode);
        AuthenticatorData authData = parseAuthenticatorData(authDataBytes);

        verifyRpAndFlags(rp, authData);
        if (!authData.has(FLAG_AT) || authData.credentialId() == null) {
            throw new VerificationException("no_attested_credential", "the AT flag and attested credential data are required");
        }
        if (authData.credentialId().length < 16 || authData.credentialId().length > 1023) {
            throw new VerificationException("bad_credential_id", "credential ID length " + authData.credentialId().length);
        }

        CoseKey key = parseCoseKey(authData.credentialPublicKey());
        if (!allowed.contains(key.algorithm())) {
            throw new VerificationException("algorithm_not_allowed", key.algorithm() + " is not allowed");
        }

        byte[] signed = concat(authDataBytes, sha256(clientDataJson));
        switch (fmt) {
            case "none" -> {
                if (attStmt.size() != 0) {
                    throw new VerificationException("malformed_attestation", "attStmt must be empty for fmt none");
                }
            }
            case "packed" -> {
                if (attStmt.has("x5c") || attStmt.has("ecdaaKeyId")) {
                    throw new VerificationException("unsupported_attestation", "packed attestation with a certificate chain is not supported");
                }
                JsonNode alg = attStmt.get("alg");
                JsonNode sig = attStmt.get("sig");
                if (alg == null || !alg.canConvertToInt() || sig == null || !sig.isBinary()) {
                    throw new VerificationException("malformed_attestation", "packed attStmt needs alg and sig");
                }
                if (alg.intValue() != key.algorithm().id()) {
                    throw new VerificationException("attestation_algorithm_mismatch", "attStmt alg " + alg.intValue()
                            + " differs from the credential algorithm " + key.algorithm().id());
                }
                if (!verify(key.algorithm(), key.publicKey(), signed, binary(sig))) {
                    throw new VerificationException("bad_attestation_signature", "packed self-attestation signature does not verify");
                }
            }
            default -> throw new VerificationException("unsupported_attestation", "attestation format " + fmt);
        }

        return new Registration(authData.credentialId(), key.algorithm(), key.publicKey(), authData.signCount(), fmt,
                authData.aaguid(), authData.has(FLAG_UV), authData.has(FLAG_BE));
    }

    /**
     * WebAuthn §7.2: verifies an assertion against the stored credential.
     *
     * @return the new signature counter to store
     */
    public static long verifyAssertion(RelyingParty rp, byte[] challenge, byte[] clientDataJson, byte[] authenticatorData,
                                       byte[] signature, CoseAlgorithm algorithm, byte[] publicKey, long storedSignCount) throws VerificationException {
        verifyClientData(rp, "webauthn.get", challenge, clientDataJson);
        AuthenticatorData authData = parseAuthenticatorData(authenticatorData);
        verifyRpAndFlags(rp, authData);
        if (authData.has(FLAG_AT)) {
            throw new VerificationException("malformed_authenticator_data", "attested credential data in an assertion");
        }
        if (!verify(algorithm, publicKey, concat(authenticatorData, sha256(clientDataJson)), signature)) {
            throw new VerificationException("bad_signature", "assertion signature does not verify");
        }
        long count = authData.signCount();
        if ((count != 0 || storedSignCount != 0) && count <= storedSignCount) {
            throw new VerificationException("counter_regression", "signature counter " + count + " <= stored " + storedSignCount
                    + " (possibly cloned authenticator)");
        }
        return count;
    }

    private static void verifyClientData(RelyingParty rp, String type, byte[] challenge, byte[] clientDataJson) throws VerificationException {
        JsonNode cd;
        try {
            cd = JSON.readTree(clientDataJson);
        } catch (IOException e) {
            throw new VerificationException("malformed_client_data", "clientDataJSON is not JSON");
        }
        if (cd == null || !cd.isObject()) {
            throw new VerificationException("malformed_client_data", "clientDataJSON is not an object");
        }
        if (!type.equals(cd.path("type").asText())) {
            throw new VerificationException("bad_type", "type " + cd.path("type").asText() + ", expected " + type);
        }
        byte[] received;
        try {
            received = B64URL.decode(cd.path("challenge").asText(""));
        } catch (IllegalArgumentException e) {
            throw new VerificationException("bad_challenge", "challenge is not base64url");
        }
        if (challenge == null || challenge.length == 0 || !MessageDigest.isEqual(challenge, received)) {
            throw new VerificationException("bad_challenge", "challenge does not match");
        }
        String origin = cd.path("origin").asText("");
        if (!rp.origins().contains(origin)) {
            throw new VerificationException("bad_origin", "origin " + origin + " is not accepted");
        }
        if (cd.path("crossOrigin").asBoolean(false)) {
            throw new VerificationException("cross_origin", "cross-origin ceremonies are not accepted");
        }
    }

    private static void verifyRpAndFlags(RelyingParty rp, AuthenticatorData authData) throws VerificationException {
        if (!MessageDigest.isEqual(sha256(rp.id().getBytes(StandardCharsets.UTF_8)), authData.rpIdHash())) {
            throw new VerificationException("bad_rp_id", "rpIdHash does not match " + rp.id());
        }
        if (!authData.has(FLAG_UP)) {
            throw new VerificationException("user_not_present", "UP flag not set");
        }
        if (rp.userVerificationRequired() && !authData.has(FLAG_UV)) {
            throw new VerificationException("user_not_verified", "UV flag not set and user verification is required");
        }
        if (authData.has(FLAG_BS) && !authData.has(FLAG_BE)) {
            throw new VerificationException("malformed_authenticator_data", "BS flag without BE");
        }
    }

    /** Parses authenticator data (WebAuthn §6.1); the attested credential public key is returned as its CBOR bytes. */
    public static AuthenticatorData parseAuthenticatorData(byte[] data) throws VerificationException {
        if (data == null || data.length < 37) {
            throw new VerificationException("malformed_authenticator_data", "authenticator data shorter than 37 bytes");
        }
        byte[] rpIdHash = Arrays.copyOfRange(data, 0, 32);
        int flags = data[32] & 0xff;
        long signCount = ((data[33] & 0xffL) << 24) | ((data[34] & 0xffL) << 16) | ((data[35] & 0xffL) << 8) | (data[36] & 0xffL);
        int off = 37;
        byte[] aaguid = null;
        byte[] credentialId = null;
        byte[] coseKey = null;
        if ((flags & FLAG_AT) != 0) {
            if (data.length < off + 18) {
                throw new VerificationException("malformed_authenticator_data", "truncated attested credential data");
            }
            aaguid = Arrays.copyOfRange(data, off, off + 16);
            int idLen = ((data[off + 16] & 0xff) << 8) | (data[off + 17] & 0xff);
            off += 18;
            if (data.length < off + idLen) {
                throw new VerificationException("malformed_authenticator_data", "truncated credential ID");
            }
            credentialId = Arrays.copyOfRange(data, off, off + idLen);
            off += idLen;
            int keyLen = Cbor.itemLength(data, off);
            coseKey = Arrays.copyOfRange(data, off, off + keyLen);
            off += keyLen;
        }
        if ((flags & FLAG_ED) != 0) {
            off += Cbor.itemLength(data, off);
        }
        if (off != data.length) {
            throw new VerificationException("malformed_authenticator_data", (data.length - off) + " trailing bytes");
        }
        return new AuthenticatorData(data, rpIdHash, flags, signCount, aaguid, credentialId, coseKey);
    }

    record CoseKey(CoseAlgorithm algorithm, byte[] publicKey) {
    }

    /** COSE_Key of type AKP: {1: 7, 3: alg, -1: pub}; private parameters are refused. */
    static CoseKey parseCoseKey(byte[] cose) throws VerificationException {
        JsonNode key = cbor(cose, "credential public key");
        if (!key.isObject()) {
            throw new VerificationException("bad_cose_key", "COSE key is not a map");
        }
        if (key.path("1").asInt(Integer.MIN_VALUE) != COSE_KTY_AKP) {
            throw new VerificationException("bad_cose_key", "kty must be AKP (7)");
        }
        JsonNode algNode = key.get("3");
        if (algNode == null || !algNode.canConvertToInt()) {
            throw new VerificationException("bad_cose_key", "alg is required");
        }
        CoseAlgorithm alg = CoseAlgorithm.fromId(algNode.intValue())
                .orElseThrow(() -> new VerificationException("algorithm_not_allowed", "COSE alg " + algNode.intValue()));
        if (key.has("-2")) {
            throw new VerificationException("bad_cose_key", "the COSE key carries private key material");
        }
        Iterator<Map.Entry<String, JsonNode>> fields = key.fields();
        while (fields.hasNext()) {
            String label = fields.next().getKey();
            if (!Set.of("1", "2", "3", "4", "-1").contains(label)) {
                throw new VerificationException("bad_cose_key", "unexpected COSE key parameter " + label);
            }
        }
        JsonNode pub = key.get("-1");
        if (pub == null || !pub.isBinary()) {
            throw new VerificationException("bad_cose_key", "pub (-1) is required");
        }
        byte[] raw = binary(pub);
        if (raw.length != alg.algorithm().publicKeyLength()) {
            throw new VerificationException("bad_cose_key", alg + " public key must be " + alg.algorithm().publicKeyLength() + " bytes");
        }
        return new CoseKey(alg, raw);
    }

    static boolean verify(CoseAlgorithm alg, byte[] publicKey, byte[] data, byte[] signature) throws VerificationException {
        try {
            return PqSignatures.verify(alg.algorithm(), PqKeys.publicKeyFromRaw(alg.algorithm(), publicKey), data, signature);
        } catch (GeneralSecurityException e) {
            throw new VerificationException("bad_signature", e.getMessage());
        }
    }

    private static JsonNode cbor(byte[] data, String what) throws VerificationException {
        try {
            if (data == null || Cbor.itemLength(data, 0) != data.length) {
                throw new VerificationException("malformed_cbor", what + ": trailing bytes");
            }
            return CBOR.readTree(data);
        } catch (IOException e) {
            throw new VerificationException("malformed_cbor", what + ": " + e.getMessage());
        }
    }

    private static byte[] binary(JsonNode node) throws VerificationException {
        try {
            return node.binaryValue();
        } catch (IOException e) {
            throw new VerificationException("malformed_cbor", e.getMessage());
        }
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] r = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }
}
