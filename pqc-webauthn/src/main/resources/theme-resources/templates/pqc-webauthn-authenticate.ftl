<#import "template.ftl" as layout>
<@layout.registrationLayout displayMessage=true; section>
<!-- template: pqc-webauthn-authenticate.ftl (pqc-webauthn) -->
    <#if section = "header">
        ${msg("pqcWebauthnLoginTitle")}
    <#elseif section = "form">
        <form id="pqc-webauthn-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
            <input type="hidden" id="clientDataJSON" name="clientDataJSON"/>
            <input type="hidden" id="authenticatorData" name="authenticatorData"/>
            <input type="hidden" id="signature" name="signature"/>
            <input type="hidden" id="credentialId" name="credentialId"/>
            <input type="hidden" id="userHandle" name="userHandle"/>
            <input type="hidden" id="error" name="error"/>
            <div class="${properties.kcFormGroupClass!}">
                <button type="button" id="pqc-webauthn-authenticate" class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!}"
                        data-challenge="${challenge}" data-rp-id="${rpId}" data-allow="${allowCredentialIds}"
                        data-user-verification="${userVerification}">${msg("pqcWebauthnLoginButton")}</button>
            </div>
        </form>
        <script type="module" src="${url.resourcesPath}/js/pqc-webauthn.js"></script>
    </#if>
</@layout.registrationLayout>
