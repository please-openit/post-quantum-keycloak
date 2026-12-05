package it.pleaseopen.keycloak.pqc.webauthn;

import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.credential.CredentialModel;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Authenticator verifying a post-quantum passkey assertion for an already identified user (after a username form):
 * as a second factor, or as an alternative to the password. Discoverable (username-less) login is not offered.
 */
public class PqcWebAuthnAuthenticatorFactory implements AuthenticatorFactory {

    public static final String PROVIDER_ID = "pqc-webauthn-authenticator";
    static final String USER_VERIFICATION_REQUIRED = "user-verification-required";

    private static final List<ProviderConfigProperty> CONFIG = ProviderConfigurationBuilder.create()
            .property().name(USER_VERIFICATION_REQUIRED).label("User verification required")
            .helpText("Refuse assertions without the UV flag (PIN or biometrics on the authenticator).")
            .type(ProviderConfigProperty.BOOLEAN_TYPE).defaultValue("false").add()
            .build();

    @Override
    public Authenticator create(KeycloakSession session) {
        return new PqcAuthenticator();
    }

    @Override
    public void init(Config.Scope config) {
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
    public String getDisplayType() {
        return "Post-quantum passkey (ML-DSA)";
    }

    @Override
    public String getReferenceCategory() {
        return PqcWebAuthnCredentials.TYPE;
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
        return new AuthenticationExecutionModel.Requirement[] { AuthenticationExecutionModel.Requirement.REQUIRED,
                AuthenticationExecutionModel.Requirement.ALTERNATIVE, AuthenticationExecutionModel.Requirement.DISABLED };
    }

    @Override
    public boolean isUserSetupAllowed() {
        return true;
    }

    @Override
    public String getHelpText() {
        return "Verifies a WebAuthn assertion signed with ML-DSA (COSE -48/-49/-50) by a passkey registered with the "
                + "'" + PqcWebAuthnRegisterFactory.PROVIDER_ID + "' required action. Experimental.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG;
    }

    private static final class PqcAuthenticator implements Authenticator {

        private static final Logger LOG = Logger.getLogger(PqcAuthenticator.class);

        private static boolean uvRequired(AuthenticationFlowContext context) {
            AuthenticatorConfigModel config = context.getAuthenticatorConfig();
            return config != null && Boolean.parseBoolean(config.getConfig().get(USER_VERIFICATION_REQUIRED));
        }

        @Override
        public void authenticate(AuthenticationFlowContext context) {
            context.challenge(form(context, null));
        }

        private Response form(AuthenticationFlowContext context, String error) {
            String challenge = PqcWebAuthnCredentials.newChallenge();
            context.getAuthenticationSession().setAuthNote(PqcWebAuthnCredentials.CHALLENGE_NOTE, challenge);
            String allow = PqcWebAuthnCredentials.of(context.getUser()).map(c -> PqcWebAuthnCredentials.data(c).credentialId)
                    .collect(Collectors.joining(","));
            var form = context.form()
                    .setAttribute("challenge", challenge)
                    .setAttribute("rpId", context.getUriInfo().getBaseUri().getHost())
                    .setAttribute("allowCredentialIds", allow)
                    .setAttribute("userVerification", uvRequired(context) ? "required" : "preferred");
            if (error != null) {
                form.setError(error);
            }
            return form.createForm("pqc-webauthn-authenticate.ftl");
        }

        @Override
        public void action(AuthenticationFlowContext context) {
            MultivaluedMap<String, String> params = context.getHttpRequest().getDecodedFormParameters();
            AuthenticationSessionModel authSession = context.getAuthenticationSession();
            String challenge = authSession.getAuthNote(PqcWebAuthnCredentials.CHALLENGE_NOTE);
            authSession.removeAuthNote(PqcWebAuthnCredentials.CHALLENGE_NOTE);
            UserModel user = context.getUser();
            context.getEvent().detail(Details.CREDENTIAL_TYPE, PqcWebAuthnCredentials.TYPE);

            String clientError = params.getFirst("error");
            if (clientError != null && !clientError.isBlank()) {
                context.getEvent().detail("reason", "client: " + clientError).error(Errors.INVALID_USER_CREDENTIALS);
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, form(context, "pqcWebauthnAuthFailed"));
                return;
            }
            try {
                if (challenge == null) {
                    throw new PqcWebAuthn.VerificationException("bad_challenge", "no pending authentication");
                }
                Optional<CredentialModel> credential = PqcWebAuthnCredentials.find(user, params.getFirst("credentialId"));
                if (credential.isEmpty()) {
                    throw new PqcWebAuthn.VerificationException("unknown_credential", "credential not registered for this user");
                }
                String userHandle = params.getFirst("userHandle");
                if (userHandle != null && !userHandle.isEmpty()
                        && !PqcWebAuthnCredentials.encode(user.getId().getBytes(java.nio.charset.StandardCharsets.UTF_8)).equals(userHandle)) {
                    throw new PqcWebAuthn.VerificationException("bad_user_handle", "userHandle does not belong to the user");
                }
                CredentialModel model = credential.get();
                PqcWebAuthnCredentials.Data data = PqcWebAuthnCredentials.data(model);
                PqcWebAuthn.CoseAlgorithm alg = PqcWebAuthn.CoseAlgorithm.fromId(data.algorithm)
                        .orElseThrow(() -> new PqcWebAuthn.VerificationException("algorithm_not_allowed", "stored algorithm " + data.algorithm));
                long count = PqcWebAuthn.verifyAssertion(
                        PqcWebAuthnCredentials.relyingParty(context.getUriInfo().getBaseUri(), uvRequired(context)),
                        PqcWebAuthnCredentials.decode(challenge),
                        PqcWebAuthnCredentials.decode(params.getFirst("clientDataJSON")),
                        PqcWebAuthnCredentials.decode(params.getFirst("authenticatorData")),
                        PqcWebAuthnCredentials.decode(params.getFirst("signature")),
                        alg, PqcWebAuthnCredentials.decode(data.publicKey), data.signCount);
                if (count != data.signCount) {
                    data.signCount = count;
                    model.setCredentialData(PqcWebAuthnCredentials.write(data));
                    user.credentialManager().updateStoredCredential(model);
                }
                context.getEvent().detail(Details.CREDENTIAL_ID, model.getId());
                context.success();
            } catch (PqcWebAuthn.VerificationException e) {
                LOG.debugf("Post-quantum passkey assertion refused for %s: %s", user.getUsername(), e.getMessage());
                context.getEvent().detail("reason", e.reason()).error(Errors.INVALID_USER_CREDENTIALS);
                context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, form(context, "pqcWebauthnAuthFailed"));
            }
        }

        @Override
        public boolean requiresUser() {
            return true;
        }

        @Override
        public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
            return PqcWebAuthnCredentials.of(user).findAny().isPresent();
        }

        @Override
        public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
            user.addRequiredAction(PqcWebAuthnRegisterFactory.PROVIDER_ID);
        }

        @Override
        public List<RequiredActionFactory> getRequiredActions(KeycloakSession session) {
            return List.of((RequiredActionFactory) session.getKeycloakSessionFactory()
                    .getProviderFactory(org.keycloak.authentication.RequiredActionProvider.class, PqcWebAuthnRegisterFactory.PROVIDER_ID));
        }

        @Override
        public void close() {
        }
    }
}
