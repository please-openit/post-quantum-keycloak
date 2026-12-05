<#import "template.ftl" as layout>
<@layout.registrationLayout displayMessage=true; section>
<!-- template: pqc-webauthn-register.ftl (pqc-webauthn) -->
    <#if section = "header">
        ${msg("pqcWebauthnRegisterTitle")}
    <#elseif section = "form">
        <form id="pqc-webauthn-form" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
            <input type="hidden" id="clientDataJSON" name="clientDataJSON"/>
            <input type="hidden" id="attestationObject" name="attestationObject"/>
            <input type="hidden" id="error" name="error"/>
            <div class="${properties.kcFormGroupClass!}">
                <label for="label" class="${properties.kcLabelClass!}">${msg("pqcWebauthnLabel")}</label>
                <input type="text" id="label" name="label" class="${properties.kcInputClass!}" value="${msg("pqcWebauthnDefaultLabel")}" maxlength="64"/>
            </div>
            <p>${msg("pqcWebauthnRegisterHelp")}</p>
            <div class="${properties.kcFormGroupClass!}">
                <button type="button" id="pqc-webauthn-register" class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!}"
                        data-challenge="${challenge}" data-rp-id="${rpId}" data-rp-name="${rpName}"
                        data-user-id="${userId}" data-user-name="${username}" data-algorithms="${algorithms}"
                        data-exclude="${excludeCredentialIds}" data-user-verification="${userVerification}">${msg("pqcWebauthnRegisterButton")}</button>
            </div>
        </form>
        <script type="module" src="${url.resourcesPath}/js/pqc-webauthn.js"></script>
    </#if>
</@layout.registrationLayout>
