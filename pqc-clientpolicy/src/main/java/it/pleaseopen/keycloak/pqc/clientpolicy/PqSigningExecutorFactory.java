package it.pleaseopen.keycloak.pqc.clientpolicy;

import java.util.Arrays;
import java.util.List;

import org.keycloak.Config.Scope;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProviderFactory;

import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;

/** Registers {@link PqSigningExecutor} under the id {@value #PROVIDER_ID}. */
public class PqSigningExecutorFactory implements ClientPolicyExecutorProviderFactory {

    public static final String PROVIDER_ID = "pqc-signature-algorithm";

    public static final String ALLOWED_FAMILIES = "allowed-families";
    public static final String DEFAULT_ALGORITHM = "default-algorithm";
    public static final String AUTO_CONFIGURE = "auto-configure";
    public static final String ENFORCE_ON_REQUESTS = "enforce-on-requests";
    public static final String ALLOW_SYMMETRIC = "allow-symmetric";

    @Override
    public ClientPolicyExecutorProvider<?> create(KeycloakSession session) {
        return new PqSigningExecutor(session);
    }

    @Override
    public void init(Scope config) {
    }

    @Override
    public void postInit(KeycloakSessionFactory factory) {
    }

    @Override
    public void close() {
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getHelpText() {
        return "Requires post-quantum signature algorithms (ML-DSA, SLH-DSA, composite ML-DSA + ECDSA/EdDSA) for ID tokens, "
                + "access tokens, userinfo, JARM responses, request objects and JWT client authentication. Missing "
                + "algorithms are set to the default one on client registration and update; classical algorithms are refused.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        ProviderConfigProperty families = new ProviderConfigProperty(ALLOWED_FAMILIES, "Allowed families",
                "Post-quantum signature families accepted. Empty means all of them.",
                ProviderConfigProperty.MULTIVALUED_LIST_TYPE, null, "ML-DSA", "SLH-DSA", "COMPOSITE");
        String[] algorithms = Arrays.stream(PqAlgorithm.values()).map(PqAlgorithm::jose).toArray(String[]::new);
        ProviderConfigProperty defaultAlgorithm = new ProviderConfigProperty(DEFAULT_ALGORITHM, "Default algorithm",
                "Algorithm set on clients that do not specify one. Must belong to an allowed family.",
                ProviderConfigProperty.LIST_TYPE, PqSigningPolicy.DEFAULT_ALGORITHM, algorithms);
        ProviderConfigProperty autoConfigure = new ProviderConfigProperty(AUTO_CONFIGURE, "Auto-configure",
                "Set missing signature algorithms to the default one on client registration and update.",
                ProviderConfigProperty.BOOLEAN_TYPE, Boolean.TRUE);
        ProviderConfigProperty enforce = new ProviderConfigProperty(ENFORCE_ON_REQUESTS, "Enforce on requests",
                "Refuse authorization, token, refresh and userinfo requests of clients whose effective signature "
                        + "algorithms (client attribute or realm default) are not post-quantum.",
                ProviderConfigProperty.BOOLEAN_TYPE, Boolean.TRUE);
        ProviderConfigProperty symmetric = new ProviderConfigProperty(ALLOW_SYMMETRIC, "Allow HMAC",
                "Accept HS256/HS384/HS512 for request objects and client_secret_jwt assertions: HMAC is not affected "
                        + "by Shor's algorithm.",
                ProviderConfigProperty.BOOLEAN_TYPE, Boolean.TRUE);
        return List.of(families, defaultAlgorithm, autoConfigure, enforce, symmetric);
    }
}
