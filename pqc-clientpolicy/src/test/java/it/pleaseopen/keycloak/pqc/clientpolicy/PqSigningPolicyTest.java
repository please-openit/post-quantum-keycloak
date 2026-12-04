package it.pleaseopen.keycloak.pqc.clientpolicy;

import static it.pleaseopen.keycloak.pqc.clientpolicy.PqSigningPolicy.ACCESS_TOKEN;
import static it.pleaseopen.keycloak.pqc.clientpolicy.PqSigningPolicy.AUTHORIZATION_RESPONSE;
import static it.pleaseopen.keycloak.pqc.clientpolicy.PqSigningPolicy.ID_TOKEN;
import static it.pleaseopen.keycloak.pqc.clientpolicy.PqSigningPolicy.REQUEST_OBJECT;
import static it.pleaseopen.keycloak.pqc.clientpolicy.PqSigningPolicy.TOKEN_ENDPOINT_AUTH;
import static it.pleaseopen.keycloak.pqc.clientpolicy.PqSigningPolicy.USER_INFO;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.services.clientpolicy.ClientPolicyException;
import org.keycloak.services.clientpolicy.context.AdminClientRegisterContext;
import org.keycloak.services.clientpolicy.context.AdminClientUpdateContext;

import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;

class PqSigningPolicyTest {

    @Test
    void acceptsEveryPostQuantumAlgorithmByDefault() {
        PqSigningPolicy policy = PqSigningPolicy.defaults();
        for (PqAlgorithm alg : PqAlgorithm.values()) {
            assertTrue(policy.isAllowed(ID_TOKEN, alg.jose()), alg.jose());
        }
        assertEquals("ML-DSA-87-ES384", policy.defaultAlgorithm());
    }

    @Test
    void refusesClassicalAndNone() {
        PqSigningPolicy policy = PqSigningPolicy.defaults();
        for (String alg : List.of("RS256", "PS512", "ES384", "EdDSA", "Ed25519", "none", "", "ml-dsa-87")) {
            assertFalse(policy.isAllowed(ID_TOKEN, alg), alg);
            assertFalse(policy.isAllowed(TOKEN_ENDPOINT_AUTH, alg), alg);
        }
        assertFalse(policy.isAllowed(ID_TOKEN, null));
    }

    @Test
    void hmacOnlyForClientSignedObjects() {
        PqSigningPolicy policy = PqSigningPolicy.defaults();
        assertTrue(policy.isAllowed(TOKEN_ENDPOINT_AUTH, "HS256"));
        assertTrue(policy.isAllowed(REQUEST_OBJECT, "HS512"));
        assertFalse(policy.isAllowed(ID_TOKEN, "HS256"));
        assertFalse(policy.isAllowed(USER_INFO, "HS256"));

        PqSigningPolicy strict = new PqSigningPolicy(null, null, false);
        assertFalse(strict.isAllowed(TOKEN_ENDPOINT_AUTH, "HS256"));
    }

    @Test
    void familiesRestrictAlgorithmsAndDefault() {
        PqSigningPolicy hybridOnly = new PqSigningPolicy(List.of("composite"), "ML-DSA-87", true);
        assertFalse(hybridOnly.isAllowed(ID_TOKEN, "ML-DSA-87"));
        assertTrue(hybridOnly.isAllowed(ID_TOKEN, "ML-DSA-65-ES256"));
        // a default outside the allowed families falls back to the family's level-5 algorithm
        assertEquals("ML-DSA-87-ES384", hybridOnly.defaultAlgorithm());

        PqSigningPolicy pure = new PqSigningPolicy(List.of("ML-DSA"), null, true);
        assertEquals("ML-DSA-87", pure.defaultAlgorithm());
        assertFalse(pure.isAllowed(ID_TOKEN, "SLH-DSA-SHAKE-128s"));

        PqSigningPolicy hashBased = new PqSigningPolicy(List.of("slh-dsa"), "SLH-DSA-SHA2-128s", true);
        assertEquals("SLH-DSA-SHA2-128s", hashBased.defaultAlgorithm());

        assertThrows(IllegalArgumentException.class, () -> new PqSigningPolicy(List.of("RSA"), null, true));
    }

    @Test
    void enforceFillsMissingAttributesButNotUserinfo() {
        Map<String, String> attrs = new HashMap<>();
        assertTrue(PqSigningPolicy.defaults().enforce(attrs, true, true).isEmpty());
        for (String a : List.of(ID_TOKEN, ACCESS_TOKEN, AUTHORIZATION_RESPONSE, REQUEST_OBJECT, TOKEN_ENDPOINT_AUTH)) {
            assertEquals("ML-DSA-87-ES384", attrs.get(a), a);
        }
        assertFalse(attrs.containsKey(USER_INFO));
    }

    @Test
    void enforceWithoutAutoConfigureLeavesAttributesUnset() {
        Map<String, String> attrs = new HashMap<>();
        assertTrue(PqSigningPolicy.defaults().enforce(attrs, true, false).isEmpty());
        assertTrue(attrs.isEmpty());
    }

    @Test
    void dynamicRegistrationDoesNotTouchAccessTokenAlgorithm() {
        Map<String, String> attrs = new HashMap<>(Map.of(ACCESS_TOKEN, "RS256"));
        assertTrue(PqSigningPolicy.defaults().enforce(attrs, false, true).isEmpty());
        assertEquals("RS256", attrs.get(ACCESS_TOKEN));
        // the runtime check still catches it
        assertEquals(Map.of(ACCESS_TOKEN, "RS256"),
                PqSigningPolicy.defaults().effectiveViolations(attrs, "ML-DSA-87", false));
    }

    @Test
    void enforceReportsEveryViolation() {
        Map<String, String> attrs = new HashMap<>(Map.of(ID_TOKEN, "RS256", USER_INFO, "ES256", ACCESS_TOKEN, "ML-DSA-65"));
        Map<String, String> v = PqSigningPolicy.defaults().enforce(attrs, true, true);
        assertEquals(Map.of(ID_TOKEN, "RS256", USER_INFO, "ES256"), v);
    }

    @Test
    void effectiveViolationsUseRealmDefault() {
        PqSigningPolicy policy = PqSigningPolicy.defaults();
        Map<String, String> empty = Map.of();
        assertEquals(Map.of(ID_TOKEN, "RS256", ACCESS_TOKEN, "RS256"), policy.effectiveViolations(empty, null, false));
        assertTrue(policy.effectiveViolations(empty, "ML-DSA-87-ES384", false).isEmpty());
        assertEquals(Map.of(ACCESS_TOKEN, "ES256"),
                policy.effectiveViolations(Map.of(ACCESS_TOKEN, "ES256"), "ML-DSA-87", false));
    }

    @Test
    void signedClientAuthMustPinAlgorithm() {
        PqSigningPolicy policy = PqSigningPolicy.defaults();
        Map<String, String> attrs = Map.of(ID_TOKEN, "ML-DSA-87", ACCESS_TOKEN, "ML-DSA-87");
        assertEquals(Map.of(TOKEN_ENDPOINT_AUTH, "(any)"), policy.effectiveViolations(attrs, null, true));
        assertTrue(policy.effectiveViolations(attrs, null, false).isEmpty());
        Map<String, String> pinned = new HashMap<>(attrs);
        pinned.put(TOKEN_ENDPOINT_AUTH, "ML-DSA-44");
        assertTrue(policy.effectiveViolations(pinned, null, true).isEmpty());
        pinned.put(TOKEN_ENDPOINT_AUTH, "PS256");
        assertEquals(Map.of(TOKEN_ENDPOINT_AUTH, "PS256"), policy.effectiveViolations(pinned, null, true));
    }

    @Test
    void executorAutoConfiguresAdminRegistration() throws Exception {
        PqSigningExecutor executor = executor(null);
        ClientRepresentation rep = new ClientRepresentation();
        rep.setClientId("app");
        rep.setProtocol("openid-connect");
        executor.executeOnEvent(new AdminClientRegisterContext(rep, null));
        assertEquals("ML-DSA-87-ES384", rep.getAttributes().get(ID_TOKEN));
        assertEquals("ML-DSA-87-ES384", rep.getAttributes().get(ACCESS_TOKEN));
    }

    @Test
    void executorRefusesClassicalUpdate() {
        PqSigningExecutor.Configuration cfg = new PqSigningExecutor.Configuration();
        cfg.setAllowedFamilies(List.of("ML-DSA"));
        PqSigningExecutor executor = executor(cfg);
        ClientRepresentation rep = new ClientRepresentation();
        rep.setAttributes(new HashMap<>(Map.of(ID_TOKEN, "ML-DSA-87-ES384")));
        ClientPolicyException e = assertThrows(ClientPolicyException.class,
                () -> executor.executeOnEvent(new AdminClientUpdateContext(rep, null, null)));
        assertEquals("invalid_client_metadata", e.getError());
        assertTrue(e.getErrorDetail().contains("id.token.signed.response.alg=ML-DSA-87-ES384"), e.getErrorDetail());
    }

    @Test
    void executorIgnoresSamlClients() throws Exception {
        ClientRepresentation rep = new ClientRepresentation();
        rep.setProtocol("saml");
        executor(null).executeOnEvent(new AdminClientRegisterContext(rep, null));
        assertEquals(null, rep.getAttributes());
    }

    private static PqSigningExecutor executor(PqSigningExecutor.Configuration cfg) {
        PqSigningExecutor executor = new PqSigningExecutor(null);
        executor.setupConfiguration(cfg == null ? new PqSigningExecutor.Configuration() : cfg);
        return executor;
    }
}
