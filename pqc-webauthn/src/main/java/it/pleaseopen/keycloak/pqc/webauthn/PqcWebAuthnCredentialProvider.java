package it.pleaseopen.keycloak.pqc.webauthn;

import org.keycloak.credential.CredentialModel;
import org.keycloak.credential.CredentialProvider;
import org.keycloak.credential.CredentialProviderFactory;
import org.keycloak.credential.CredentialTypeMetadata;
import org.keycloak.credential.CredentialTypeMetadataContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

/**
 * Declares the {@value PqcWebAuthnCredentials#TYPE} credential type, so that the account console lists post-quantum
 * passkeys and lets the user remove them or register a new one.
 */
public class PqcWebAuthnCredentialProvider implements CredentialProvider<CredentialModel> {

    private final KeycloakSession session;

    public PqcWebAuthnCredentialProvider(KeycloakSession session) {
        this.session = session;
    }

    @Override
    public String getType() {
        return PqcWebAuthnCredentials.TYPE;
    }

    @Override
    public CredentialModel createCredential(RealmModel realm, UserModel user, CredentialModel credentialModel) {
        return user.credentialManager().createStoredCredential(credentialModel);
    }

    @Override
    public boolean deleteCredential(RealmModel realm, UserModel user, String credentialId) {
        return user.credentialManager().removeStoredCredentialById(credentialId);
    }

    @Override
    public CredentialModel getCredentialFromModel(CredentialModel model) {
        return model;
    }

    @Override
    public CredentialTypeMetadata getCredentialTypeMetadata(CredentialTypeMetadataContext metadataContext) {
        return CredentialTypeMetadata.builder()
                .type(getType())
                .category(CredentialTypeMetadata.Category.TWO_FACTOR)
                .displayName("pqcWebauthnDisplayName")
                .helpText("pqcWebauthnHelpText")
                .iconCssClass("kcAuthenticatorWebAuthnClass")
                .createAction(PqcWebAuthnRegisterFactory.PROVIDER_ID)
                .removeable(true)
                .build(session);
    }

    public static class Factory implements CredentialProviderFactory<PqcWebAuthnCredentialProvider> {
        public static final String PROVIDER_ID = "pqc-webauthn";

        @Override
        public PqcWebAuthnCredentialProvider create(KeycloakSession session) {
            return new PqcWebAuthnCredentialProvider(session);
        }

        @Override
        public String getId() {
            return PROVIDER_ID;
        }
    }
}
