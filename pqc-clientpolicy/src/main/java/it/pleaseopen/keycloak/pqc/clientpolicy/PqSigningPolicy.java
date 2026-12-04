package it.pleaseopen.keycloak.pqc.clientpolicy;

import java.util.Collection;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;

/**
 * Decides whether a JOSE signature algorithm is acceptable for a client, independently of Keycloak's runtime so that
 * the rules can be unit tested. {@link PqSigningExecutor} applies it to client registrations, updates and requests.
 *
 * <p>An algorithm is accepted when it is a post-quantum algorithm of an allowed family (ML-DSA, SLH-DSA, composite),
 * or, when {@code allowSymmetric} is set, an HMAC algorithm: HS256/384/512 rely on a shared secret and SHA-2, which
 * Shor's algorithm does not affect (Grover only halves the security level). {@code none} and classical asymmetric
 * algorithms (RS*, PS*, ES*, EdDSA) are always refused.</p>
 */
public final class PqSigningPolicy {

    /** Client attributes holding a signature algorithm, in the order they are checked. */
    public static final String ID_TOKEN = "id.token.signed.response.alg";
    public static final String ACCESS_TOKEN = "access.token.signed.response.alg";
    public static final String USER_INFO = "user.info.response.signature.alg";
    public static final String AUTHORIZATION_RESPONSE = "authorization.signed.response.alg";
    public static final String REQUEST_OBJECT = "request.object.signature.alg";
    public static final String TOKEN_ENDPOINT_AUTH = "token.endpoint.auth.signing.alg";

    /**
     * Attributes set to the default algorithm when missing. The userinfo attribute is not in the list: when it is
     * absent the userinfo response is plain JSON (nothing to forge), and filling it would turn every userinfo
     * response into a JWT and break relying parties that expect JSON.
     */
    public static final List<String> AUTO_CONFIGURED = List.of(ID_TOKEN, ACCESS_TOKEN, AUTHORIZATION_RESPONSE,
            REQUEST_OBJECT, TOKEN_ENDPOINT_AUTH);

    /** Every attribute validated when present. */
    public static final List<String> VALIDATED = List.of(ID_TOKEN, ACCESS_TOKEN, USER_INFO, AUTHORIZATION_RESPONSE,
            REQUEST_OBJECT, TOKEN_ENDPOINT_AUTH);

    /**
     * Attributes that are not part of the RFC 7591 client metadata: a dynamic registration update does not carry
     * them, so a missing value there means "unchanged" and must not be overwritten with the default.
     */
    public static final Set<String> ADMIN_API_ONLY = Set.of(ACCESS_TOKEN);

    public static final String DEFAULT_ALGORITHM = PqAlgorithm.ML_DSA_87_ES384.jose();

    private static final Set<String> HMAC = Set.of("HS256", "HS384", "HS512");
    private static final Set<String> SERVER_SIGNED = Set.of(ID_TOKEN, ACCESS_TOKEN, USER_INFO, AUTHORIZATION_RESPONSE);

    private final Set<PqAlgorithm.Family> families;
    private final String defaultAlgorithm;
    private final boolean allowSymmetric;

    public PqSigningPolicy(Collection<String> allowedFamilies, String defaultAlgorithm, boolean allowSymmetric) {
        this.families = parseFamilies(allowedFamilies);
        this.allowSymmetric = allowSymmetric;
        PqAlgorithm def = defaultAlgorithm == null ? null : PqAlgorithm.fromJose(defaultAlgorithm.trim()).orElse(null);
        if (def == null || !families.contains(def.family())) {
            def = families.contains(PqAlgorithm.Family.COMPOSITE) ? PqAlgorithm.ML_DSA_87_ES384
                    : families.contains(PqAlgorithm.Family.ML_DSA) ? PqAlgorithm.ML_DSA_87 : PqAlgorithm.SLH_DSA_SHAKE_128S;
        }
        this.defaultAlgorithm = def.jose();
    }

    public static PqSigningPolicy defaults() {
        return new PqSigningPolicy(null, DEFAULT_ALGORITHM, true);
    }

    public String defaultAlgorithm() {
        return defaultAlgorithm;
    }

    public Set<PqAlgorithm.Family> families() {
        return Collections.unmodifiableSet(families);
    }

    /**
     * Returns whether {@code alg} may be used for {@code attribute}. Keycloak never signs tokens with a shared
     * secret it hands out, so HMAC is only accepted for what the client signs (request objects, client assertions).
     */
    public boolean isAllowed(String attribute, String alg) {
        if (alg == null || alg.isBlank()) {
            return false;
        }
        if (HMAC.contains(alg)) {
            return allowSymmetric && !SERVER_SIGNED.contains(attribute);
        }
        return PqAlgorithm.fromJose(alg).map(pq -> families.contains(pq.family())).orElse(false);
    }

    /**
     * Validates the signature attributes of a proposed client and fills the missing ones with the default algorithm.
     *
     * @param attributes the client attributes, modified in place
     * @param adminApi whether the request comes from the admin REST API (full representation) or from dynamic
     *                 client registration (RFC 7591 metadata only)
     * @param autoConfigure whether missing attributes are set to the default algorithm; when false they are left
     *                      unset and the realm default applies, which {@link #effectiveViolations} checks at runtime
     * @return the attributes that hold a refused algorithm, with that algorithm; empty when the client is compliant
     */
    public Map<String, String> enforce(Map<String, String> attributes, boolean adminApi, boolean autoConfigure) {
        Map<String, String> violations = new LinkedHashMap<>();
        for (String attribute : VALIDATED) {
            if (!adminApi && ADMIN_API_ONLY.contains(attribute)) {
                continue;
            }
            String alg = attributes.get(attribute);
            if (alg == null || alg.isEmpty()) {
                if (autoConfigure && AUTO_CONFIGURED.contains(attribute)) {
                    attributes.put(attribute, defaultAlgorithm);
                }
                continue;
            }
            if (!isAllowed(attribute, alg)) {
                violations.put(attribute, alg);
            }
        }
        return violations;
    }

    /**
     * Checks the algorithms a client actually gets at runtime: the attribute when set, otherwise the realm default
     * signature algorithm (RS256 when the realm has none). This catches clients created before the policy existed
     * and clients that rely on a classical realm default.
     *
     * @param usesSignedClientAuth whether the client authenticates with a signed JWT (private_key_jwt or
     *                             client_secret_jwt); its assertion algorithm must then be pinned to an allowed one,
     *                             since an unset attribute lets the client pick any algorithm
     */
    public Map<String, String> effectiveViolations(Map<String, String> attributes, String realmDefaultAlgorithm,
                                                   boolean usesSignedClientAuth) {
        Map<String, String> violations = new LinkedHashMap<>();
        String realmDefault = realmDefaultAlgorithm == null || realmDefaultAlgorithm.isEmpty() ? "RS256" : realmDefaultAlgorithm;
        for (String attribute : List.of(ID_TOKEN, ACCESS_TOKEN)) {
            String alg = attributes.getOrDefault(attribute, "");
            String effective = alg.isEmpty() ? realmDefault : alg;
            if (!isAllowed(attribute, effective)) {
                violations.put(attribute, effective);
            }
        }
        for (String attribute : List.of(USER_INFO, AUTHORIZATION_RESPONSE, REQUEST_OBJECT)) {
            String alg = attributes.getOrDefault(attribute, "");
            if (!alg.isEmpty() && !isAllowed(attribute, alg)) {
                violations.put(attribute, alg);
            }
        }
        if (usesSignedClientAuth) {
            String alg = attributes.getOrDefault(TOKEN_ENDPOINT_AUTH, "");
            if (!isAllowed(TOKEN_ENDPOINT_AUTH, alg)) {
                violations.put(TOKEN_ENDPOINT_AUTH, alg.isEmpty() ? "(any)" : alg);
            }
        }
        return violations;
    }

    static Set<PqAlgorithm.Family> parseFamilies(Collection<String> names) {
        if (names == null || names.isEmpty()) {
            return EnumSet.allOf(PqAlgorithm.Family.class);
        }
        EnumSet<PqAlgorithm.Family> result = EnumSet.noneOf(PqAlgorithm.Family.class);
        for (String name : names) {
            if (name == null || name.isBlank()) {
                continue;
            }
            String n = name.trim().toUpperCase(Locale.ROOT).replace('-', '_');
            try {
                result.add(PqAlgorithm.Family.valueOf(n));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Unknown post-quantum signature family: " + name
                        + " (expected ML-DSA, SLH-DSA or COMPOSITE)");
            }
        }
        if (result.isEmpty()) {
            return EnumSet.allOf(PqAlgorithm.Family.class);
        }
        return result;
    }
}
