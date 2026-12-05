// Browser side of the post-quantum passkey ceremonies (pqc-webauthn). The options come from data attributes set by
// the server; responses are base64url-encoded into the hidden form fields and posted back. Errors are posted too, so
// that the server records them as events.
const b64u = {
  encode(buffer) {
    const bytes = new Uint8Array(buffer);
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  },
  decode(text) {
    const b64 = text.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  },
};
const list = (value) => (value ? value.split(',').filter(Boolean) : []);
const form = document.getElementById('pqc-webauthn-form');
const set = (id, value) => { document.getElementById(id).value = value; };
const fail = (e) => { set('error', `${e.name}: ${e.message}`); form.submit(); };

async function register(button) {
  const d = button.dataset;
  const credential = await navigator.credentials.create({
    publicKey: {
      challenge: b64u.decode(d.challenge),
      rp: { id: d.rpId, name: d.rpName },
      user: { id: b64u.decode(d.userId), name: d.userName, displayName: d.userName },
      pubKeyCredParams: list(d.algorithms).map((alg) => ({ type: 'public-key', alg: Number(alg) })),
      excludeCredentials: list(d.exclude).map((id) => ({ type: 'public-key', id: b64u.decode(id) })),
      authenticatorSelection: { residentKey: 'discouraged', userVerification: d.userVerification },
      attestation: 'none',
      timeout: 120000,
    },
  });
  set('clientDataJSON', b64u.encode(credential.response.clientDataJSON));
  set('attestationObject', b64u.encode(credential.response.attestationObject));
  form.submit();
}

async function authenticate(button) {
  const d = button.dataset;
  const credential = await navigator.credentials.get({
    publicKey: {
      challenge: b64u.decode(d.challenge),
      rpId: d.rpId,
      allowCredentials: list(d.allow).map((id) => ({ type: 'public-key', id: b64u.decode(id) })),
      userVerification: d.userVerification,
      timeout: 120000,
    },
  });
  set('clientDataJSON', b64u.encode(credential.response.clientDataJSON));
  set('authenticatorData', b64u.encode(credential.response.authenticatorData));
  set('signature', b64u.encode(credential.response.signature));
  set('credentialId', b64u.encode(credential.rawId));
  set('userHandle', credential.response.userHandle ? b64u.encode(credential.response.userHandle) : '');
  form.submit();
}

for (const [id, ceremony] of [['pqc-webauthn-register', register], ['pqc-webauthn-authenticate', authenticate]]) {
  const button = document.getElementById(id);
  if (button) button.addEventListener('click', () => ceremony(button).catch(fail));
}
