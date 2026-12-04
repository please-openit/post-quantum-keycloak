package it.pleaseopen.keycloak.pqc.clientpolicy;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

import org.keycloak.OAuthErrorException;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.representations.idm.ClientPolicyExecutorConfigurationRepresentation;
import org.keycloak.representations.idm.ClientRepresentation;
import org.keycloak.services.clientpolicy.ClientPolicyContext;
import org.keycloak.services.clientpolicy.ClientPolicyException;
import org.keycloak.services.clientpolicy.context.AdminClientRegisterContext;
import org.keycloak.services.clientpolicy.context.AdminClientUpdateContext;
import org.keycloak.services.clientpolicy.context.ClientModelContext;
import org.keycloak.services.clientpolicy.context.DynamicClientRegisterContext;
import org.keycloak.services.clientpolicy.context.DynamicClientUpdateContext;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider;

import com.fasterxml.jackson.annotation.JsonProperty;
import org.jboss.logging.Logger;

/**
 * Client policy executor requiring post-quantum signature algorithms on OIDC clients.
 *
 * <ul>
 *   <li>On client registration and update (admin REST API and dynamic registration), missing signature attributes
 *   are set to the default algorithm and refused algorithms make the request fail.</li>
 *   <li>On authorization, token, refresh and userinfo requests ({@code enforce-on-requests}), the algorithms the
 *   client actually gets (attribute or realm default) are checked, so clients created before the policy, or relying
 *   on a classical realm default, are blocked instead of silently receiving classical tokens.</li>
 * </ul>
 */
public class PqSigningExecutor implements ClientPolicyExecutorProvider<PqSigningExecutor.Configuration> {

    private static final Logger LOG = Logger.getLogger(PqSigningExecutor.class);

    private static final List<String> SIGNED_JWT_AUTHENTICATORS = List.of("client-jwt", "client-secret-jwt");

    private final KeycloakSession session;
    private Configuration configuration = new Configuration();
    private PqSigningPolicy policy = PqSigningPolicy.defaults();

    public PqSigningExecutor(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public String getProviderId() {
        return PqSigningExecutorFactory.PROVIDER_ID;
    }

    @Override
    public Class<Configuration> getExecutorConfigurationClass() {
        return Configuration.class;
    }

    @Override
    public void setupConfiguration(Configuration config) {
        this.configuration = Optional.ofNullable(config).orElseGet(Configuration::new);
        this.policy = new PqSigningPolicy(configuration.getAllowedFamilies(), configuration.getDefaultAlgorithm(),
                configuration.isAllowSymmetric());
    }

    public static class Configuration extends ClientPolicyExecutorConfigurationRepresentation {

        @JsonProperty(PqSigningExecutorFactory.ALLOWED_FAMILIES)
        protected List<String> allowedFamilies;

        @JsonProperty(PqSigningExecutorFactory.DEFAULT_ALGORITHM)
        protected String defaultAlgorithm;

        @JsonProperty(PqSigningExecutorFactory.AUTO_CONFIGURE)
        protected Boolean autoConfigure;

        @JsonProperty(PqSigningExecutorFactory.ENFORCE_ON_REQUESTS)
        protected Boolean enforceOnRequests;

        @JsonProperty(PqSigningExecutorFactory.ALLOW_SYMMETRIC)
        protected Boolean allowSymmetric;

        public List<String> getAllowedFamilies() {
            return allowedFamilies;
        }

        public void setAllowedFamilies(List<String> allowedFamilies) {
            this.allowedFamilies = allowedFamilies;
        }

        public String getDefaultAlgorithm() {
            return defaultAlgorithm;
        }

        public void setDefaultAlgorithm(String defaultAlgorithm) {
            this.defaultAlgorithm = defaultAlgorithm;
        }

        public boolean isAutoConfigure() {
            return autoConfigure == null || autoConfigure;
        }

        public void setAutoConfigure(Boolean autoConfigure) {
            this.autoConfigure = autoConfigure;
        }

        public boolean isEnforceOnRequests() {
            return enforceOnRequests == null || enforceOnRequests;
        }

        public void setEnforceOnRequests(Boolean enforceOnRequests) {
            this.enforceOnRequests = enforceOnRequests;
        }

        public boolean isAllowSymmetric() {
            return allowSymmetric == null || allowSymmetric;
        }

        public void setAllowSymmetric(Boolean allowSymmetric) {
            this.allowSymmetric = allowSymmetric;
        }
    }

    PqSigningPolicy policy() {
        return policy;
    }

    @Override
    public void executeOnEvent(ClientPolicyContext context) throws ClientPolicyException {
        switch (context.getEvent()) {
            case REGISTER:
            case UPDATE:
                onClientChange(context);
                return;
            case AUTHORIZATION_REQUEST:
            case PUSHED_AUTHORIZATION_REQUEST:
            case TOKEN_REQUEST:
            case TOKEN_REFRESH:
            case SERVICE_ACCOUNT_TOKEN_REQUEST:
            case RESOURCE_OWNER_PASSWORD_CREDENTIALS_REQUEST:
            case BACKCHANNEL_TOKEN_REQUEST:
            case DEVICE_TOKEN_REQUEST:
            case TOKEN_EXCHANGE_REQUEST:
            case USERINFO_REQUEST:
                if (configuration.isEnforceOnRequests()) {
                    onRequest(context);
                }
                return;
            default:
        }
    }

    private void onClientChange(ClientPolicyContext context) throws ClientPolicyException {
        ClientRepresentation rep;
        boolean adminApi;
        if (context instanceof AdminClientRegisterContext c) {
            rep = c.getProposedClientRepresentation();
            adminApi = true;
        } else if (context instanceof AdminClientUpdateContext c) {
            rep = c.getProposedClientRepresentation();
            adminApi = true;
        } else if (context instanceof DynamicClientRegisterContext c) {
            rep = c.getProposedClientRepresentation();
            adminApi = false;
        } else if (context instanceof DynamicClientUpdateContext c) {
            rep = c.getProposedClientRepresentation();
            adminApi = false;
        } else {
            throw new ClientPolicyException(OAuthErrorException.INVALID_REQUEST, "not allowed input format.");
        }
        if (rep == null || (rep.getProtocol() != null && !"openid-connect".equals(rep.getProtocol()))) {
            return;
        }
        Map<String, String> attributes = Optional.ofNullable(rep.getAttributes()).orElseGet(HashMap::new);
        Map<String, String> violations = policy.enforce(attributes, adminApi, configuration.isAutoConfigure());
        rep.setAttributes(attributes);
        if (!violations.isEmpty()) {
            LOG.debugf("Client %s refused, non post-quantum signature algorithms: %s", rep.getClientId(), violations);
            throw new ClientPolicyException(OAuthErrorException.INVALID_CLIENT_METADATA,
                    "signature algorithm not allowed by the post-quantum policy: " + describe(violations));
        }
    }

    private void onRequest(ClientPolicyContext context) throws ClientPolicyException {
        ClientModel client = context instanceof ClientModelContext c && c.getClient() != null
                ? c.getClient() : session.getContext().getClient();
        if (client == null || (client.getProtocol() != null && !"openid-connect".equals(client.getProtocol()))) {
            return;
        }
        RealmModel realm = client.getRealm() != null ? client.getRealm() : session.getContext().getRealm();
        String realmDefault = realm == null ? null : realm.getDefaultSignatureAlgorithm();
        boolean signedClientAuth = !client.isPublicClient()
                && SIGNED_JWT_AUTHENTICATORS.contains(client.getClientAuthenticatorType());
        Map<String, String> violations = policy.effectiveViolations(
                Optional.ofNullable(client.getAttributes()).orElseGet(HashMap::new), realmDefault, signedClientAuth);
        if (!violations.isEmpty()) {
            LOG.debugf("Request of client %s refused, non post-quantum signature algorithms: %s", client.getClientId(), violations);
            throw new ClientPolicyException(OAuthErrorException.UNAUTHORIZED_CLIENT,
                    "client configuration not allowed by the post-quantum policy: " + describe(violations));
        }
    }

    private static String describe(Map<String, String> violations) {
        return violations.entrySet().stream().map(e -> e.getKey() + "=" + e.getValue()).collect(Collectors.joining(", "));
    }
}
