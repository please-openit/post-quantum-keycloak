package it.pleaseopen.keycloak.pqc.webauthn;

import java.util.Set;
import java.util.stream.Collectors;

import jakarta.ws.rs.core.MultivaluedMap;

import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.authentication.CredentialRegistrator;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.credential.CredentialModel;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

import it.pleaseopen.keycloak.pqc.webauthn.PqcWebAuthn.CoseAlgorithm;

/**
 * Required action registering a post-quantum passkey. Server options ({@code --spi-required-action--pqc-webauthn-register--...}):
 * {@code user-verification} ({@code preferred} by default, or {@code required}) and {@code algorithms} (COSE
 * identifiers, default {@code -50,-49,-48}: ML-DSA-87 preferred).
 */
public class PqcWebAuthnRegisterFactory implements RequiredActionFactory {

    public static final String PROVIDER_ID = "pqc-webauthn-register";

    private boolean userVerificationRequired;
    private Set<CoseAlgorithm> algorithms;
    private String algorithmList;

    @Override
    public void init(Config.Scope config) {
        userVerificationRequired = "required".equalsIgnoreCase(config.get("user-verification", "preferred"));
        algorithms = PqcWebAuthnCredentials.algorithms(config.get("algorithms", "-50,-49,-48"));
        // order of preference: strongest first
        algorithmList = algorithms.stream().sorted((a, b) -> Integer.compare(a.id(), b.id()))
                .map(a -> Integer.toString(a.id())).collect(Collectors.joining(","));
    }

    @Override
    public RequiredActionProvider create(KeycloakSession session) {
        return new Register();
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
    public String getDisplayText() {
        return "Post-quantum passkey (ML-DSA) registration";
    }

    @Override
    public boolean isOneTimeAction() {
        return true;
    }

    private final class Register implements RequiredActionProvider, CredentialRegistrator {

        private static final Logger LOG = Logger.getLogger(Register.class);

        @Override
        public void evaluateTriggers(RequiredActionContext context) {
        }

        @Override
        public void requiredActionChallenge(RequiredActionContext context) {
            context.challenge(form(context, null));
        }

        private jakarta.ws.rs.core.Response form(RequiredActionContext context, String error) {
            UserModel user = context.getUser();
            String challenge = PqcWebAuthnCredentials.newChallenge();
            context.getAuthenticationSession().setAuthNote(PqcWebAuthnCredentials.CHALLENGE_NOTE, challenge);
            String rpName = context.getRealm().getDisplayName() != null ? context.getRealm().getDisplayName() : context.getRealm().getName();
            String exclude = PqcWebAuthnCredentials.of(user).map(c -> PqcWebAuthnCredentials.data(c).credentialId)
                    .collect(Collectors.joining(","));
            var form = context.form()
                    .setAttribute("challenge", challenge)
                    .setAttribute("rpId", PqcWebAuthnCredentials.relyingParty(context.getUriInfo().getBaseUri(), userVerificationRequired).id())
                    .setAttribute("rpName", rpName)
                    .setAttribute("userId", PqcWebAuthnCredentials.encode(user.getId().getBytes(java.nio.charset.StandardCharsets.UTF_8)))
                    .setAttribute("username", user.getUsername())
                    .setAttribute("algorithms", algorithmList)
                    .setAttribute("excludeCredentialIds", exclude)
                    .setAttribute("userVerification", userVerificationRequired ? "required" : "preferred");
            if (error != null) {
                form.setError(error);
            }
            return form.createForm("pqc-webauthn-register.ftl");
        }

        @Override
        public void processAction(RequiredActionContext context) {
            MultivaluedMap<String, String> params = context.getHttpRequest().getDecodedFormParameters();
            AuthenticationSessionModel authSession = context.getAuthenticationSession();
            // single use: a replayed response no longer finds its challenge
            String challenge = authSession.getAuthNote(PqcWebAuthnCredentials.CHALLENGE_NOTE);
            authSession.removeAuthNote(PqcWebAuthnCredentials.CHALLENGE_NOTE);
            var event = context.getEvent().event(EventType.UPDATE_CREDENTIAL).detail(Details.CREDENTIAL_TYPE, PqcWebAuthnCredentials.TYPE);

            String clientError = params.getFirst("error");
            if (clientError != null && !clientError.isBlank()) {
                event.detail("reason", "client: " + clientError).error(Errors.INVALID_REGISTRATION);
                context.challenge(form(context, "pqcWebauthnRegisterFailed"));
                return;
            }
            try {
                if (challenge == null) {
                    throw new PqcWebAuthn.VerificationException("bad_challenge", "no pending registration");
                }
                PqcWebAuthn.Registration r = PqcWebAuthn.verifyRegistration(
                        PqcWebAuthnCredentials.relyingParty(context.getUriInfo().getBaseUri(), userVerificationRequired),
                        PqcWebAuthnCredentials.decode(challenge),
                        PqcWebAuthnCredentials.decode(params.getFirst("clientDataJSON")),
                        PqcWebAuthnCredentials.decode(params.getFirst("attestationObject")),
                        algorithms);
                String id = PqcWebAuthnCredentials.encode(r.credentialId());
                if (PqcWebAuthnCredentials.find(context.getUser(), id).isPresent()) {
                    throw new PqcWebAuthn.VerificationException("duplicate_credential", "credential already registered");
                }
                CredentialModel stored = context.getSession().getProvider(org.keycloak.credential.CredentialProvider.class, PqcWebAuthnCredentialProvider.Factory.PROVIDER_ID)
                        .createCredential(context.getRealm(), context.getUser(), PqcWebAuthnCredentials.toModel(r, params.getFirst("label")));
                event.detail(Details.CREDENTIAL_ID, stored.getId()).detail("algorithm", r.algorithm().algorithm().jose())
                        .detail("attestation_format", r.format()).success();
                context.success();
            } catch (PqcWebAuthn.VerificationException e) {
                LOG.debugf("Post-quantum passkey registration refused for %s: %s", context.getUser().getUsername(), e.getMessage());
                event.detail("reason", e.reason()).error(Errors.INVALID_REGISTRATION);
                context.challenge(form(context, "pqcWebauthnRegisterFailed"));
            }
        }

        @Override
        public String getCredentialType(KeycloakSession session, AuthenticationSessionModel authenticationSession) {
            return PqcWebAuthnCredentials.TYPE;
        }

        @Override
        public void close() {
        }
    }
}
