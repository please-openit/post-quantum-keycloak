package it.pleaseopen.keycloak.pqc.webauthn;

import java.io.IOException;
import java.net.URI;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import org.keycloak.common.util.Time;
import org.keycloak.common.util.UriUtils;
import org.keycloak.credential.CredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.util.JsonSerialization;

import it.pleaseopen.keycloak.pqc.webauthn.PqcWebAuthn.CoseAlgorithm;
import it.pleaseopen.keycloak.pqc.webauthn.PqcWebAuthn.RelyingParty;

/** Storage of post-quantum passkeys as Keycloak credentials of type {@value #TYPE}, and shared ceremony helpers. */
public final class PqcWebAuthnCredentials {

    /** Separate from Keycloak's "webauthn" / "webauthn-passwordless" so that the native policy never sees them. */
    public static final String TYPE = "webauthn-pqc";
    static final String CHALLENGE_NOTE = "pqc-webauthn-challenge";

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Base64.Encoder B64URL = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64URL_DECODER = Base64.getUrlDecoder();

    private PqcWebAuthnCredentials() {
    }

    /** credentialData of the stored credential (public data only; secretData is empty). */
    public static class Data {
        public String credentialId;
        public int algorithm;
        public String publicKey;
        public long signCount;
        public String aaguid;
        public String format;
        public boolean userVerified;
        public boolean backupEligible;
    }

    static CredentialModel toModel(PqcWebAuthn.Registration r, String label) {
        Data d = new Data();
        d.credentialId = B64URL.encodeToString(r.credentialId());
        d.algorithm = r.algorithm().id();
        d.publicKey = B64URL.encodeToString(r.publicKey());
        d.signCount = r.signCount();
        d.aaguid = r.aaguid() == null ? null : HexFormat.of().formatHex(r.aaguid());
        d.format = r.format();
        d.userVerified = r.userVerified();
        d.backupEligible = r.backupEligible();
        CredentialModel m = new CredentialModel();
        m.setType(TYPE);
        m.setUserLabel(label == null || label.isBlank() ? "Passkey " + r.algorithm().algorithm().jose() : label.trim());
        m.setCreatedDate(Time.currentTimeMillis());
        m.setCredentialData(write(d));
        m.setSecretData("{}");
        return m;
    }

    static Data data(CredentialModel m) {
        try {
            return JsonSerialization.readValue(m.getCredentialData(), Data.class);
        } catch (IOException e) {
            throw new IllegalStateException("Unreadable " + TYPE + " credential " + m.getId(), e);
        }
    }

    static String write(Data d) {
        try {
            return JsonSerialization.writeValueAsString(d);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static Stream<CredentialModel> of(UserModel user) {
        return user.credentialManager().getStoredCredentialsByTypeStream(TYPE);
    }

    /** The user's credential with this ID (constant-time comparison of the decoded IDs). */
    static Optional<CredentialModel> find(UserModel user, String credentialIdB64) {
        byte[] wanted;
        try {
            wanted = B64URL_DECODER.decode(credentialIdB64 == null ? "" : credentialIdB64);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        return of(user).filter(c -> MessageDigest.isEqual(B64URL_DECODER.decode(data(c).credentialId), wanted)).findFirst();
    }

    static String newChallenge() {
        byte[] c = new byte[32];
        RANDOM.nextBytes(c);
        return B64URL.encodeToString(c);
    }

    static byte[] decode(String b64url) throws PqcWebAuthn.VerificationException {
        try {
            return B64URL_DECODER.decode(b64url == null ? "" : b64url);
        } catch (IllegalArgumentException e) {
            throw new PqcWebAuthn.VerificationException("malformed_request", "parameter is not base64url");
        }
    }

    static String encode(byte[] b) {
        return B64URL.encodeToString(b);
    }

    /**
     * The RP ID is the host of the frontend URL (as Keycloak's WebAuthn policy does by default) and the only accepted
     * origin is the frontend origin: a reverse proxy must preserve it (hostname options).
     */
    static RelyingParty relyingParty(URI baseUri, boolean userVerificationRequired) {
        return new RelyingParty(baseUri.getHost(), Set.of(UriUtils.getOrigin(baseUri)), userVerificationRequired);
    }

    /** Parses a comma-separated list of COSE algorithm identifiers, keeping the ML-DSA ones. */
    static Set<CoseAlgorithm> algorithms(String list) {
        if (list == null || list.isBlank()) {
            return EnumSet.allOf(CoseAlgorithm.class);
        }
        Set<CoseAlgorithm> result = Stream.of(list.split(",")).map(String::trim).filter(s -> !s.isEmpty())
                .map(Integer::parseInt).map(CoseAlgorithm::fromId).flatMap(Optional::stream)
                .collect(Collectors.toCollection(() -> EnumSet.noneOf(CoseAlgorithm.class)));
        return result.isEmpty() ? EnumSet.allOf(CoseAlgorithm.class) : result;
    }
}
