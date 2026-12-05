// SAML 2.0 service provider for the e2e tests: builds AuthnRequests (redirect binding, or POST binding signed with a
// post-quantum key), catches the SAMLResponse posted to the ACS, and verifies XML signatures independently of
// Keycloak: canonicalization and reference digests by xml-crypto, ML-DSA / SLH-DSA by Node's crypto (OpenSSL).
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { SignedXml } from 'xml-crypto';
import { DOMParser } from '@xmldom/xmldom';
import { KEYCLOAK_URL, TEST_USER } from './config.js';

export const SP_ENTITY_ID = 'http://localhost:3999/saml-sp';
export const ACS_URL = 'http://localhost:3999/saml/acs';

const XMLDSIG_MORE_2026 = 'http://www.w3.org/2026/08/xmldsig-more#';
/** Keycloak SignatureAlgorithm name -> { XML signature method URI, OpenSSL key type }. */
export const PQ_XML_ALGS = {
  MLDSA_44: { uri: `${XMLDSIG_MORE_2026}ml-dsa-44`, keyType: 'ml-dsa-44', jose: 'ML-DSA-44' },
  MLDSA_65: { uri: `${XMLDSIG_MORE_2026}ml-dsa-65`, keyType: 'ml-dsa-65', jose: 'ML-DSA-65' },
  MLDSA_87: { uri: `${XMLDSIG_MORE_2026}ml-dsa-87`, keyType: 'ml-dsa-87', jose: 'ML-DSA-87' },
  SLHDSA_SHA2_128S: { uri: `${XMLDSIG_MORE_2026}slh-dsa-sha2-128s`, keyType: 'slh-dsa-sha2-128s', jose: 'SLH-DSA-SHA2-128s' },
  SLHDSA_SHAKE_128S: { uri: `${XMLDSIG_MORE_2026}slh-dsa-shake-128s`, keyType: 'slh-dsa-shake-128s', jose: 'SLH-DSA-SHAKE-128s' },
};
const SHA512 = 'http://www.w3.org/2001/04/xmlenc#sha512';
const EXC_C14N = 'http://www.w3.org/2001/10/xml-exc-c14n#';
const ENVELOPED = 'http://www.w3.org/2000/09/xmldsig#enveloped-signature';

/** xml-crypto SignatureAlgorithm for a pure ML-DSA / SLH-DSA method (empty context), backed by OpenSSL. */
function pqSignatureAlgorithm(uri, keyType) {
  return class {
    getAlgorithmName() {
      return uri;
    }

    getSignature(signedInfo, privateKey) {
      return crypto.sign(null, Buffer.from(signedInfo, 'utf8'), privateKey).toString('base64');
    }

    verifySignature(material, key, signatureValue) {
      if (key.asymmetricKeyType !== keyType) throw new Error(`key type ${key.asymmetricKeyType}, signature method needs ${keyType}`);
      return crypto.verify(null, Buffer.from(material, 'utf8'), key, Buffer.from(signatureValue, 'base64'));
    }
  };
}

function signedXml(options) {
  const sig = new SignedXml(options);
  for (const { uri, keyType } of Object.values(PQ_XML_ALGS)) sig.SignatureAlgorithms[uri] = pqSignatureAlgorithm(uri, keyType);
  return sig;
}

const parse = (xml) => new DOMParser().parseFromString(xml, 'text/xml');
const ns = { ds: 'http://www.w3.org/2000/09/xmldsig#', md: 'urn:oasis:names:tc:SAML:2.0:metadata', saml: 'urn:oasis:names:tc:SAML:2.0:assertion' };

function elements(node, nsUri, localName) {
  return Array.from(node.getElementsByTagNameNS(nsUri, localName));
}

/**
 * Verifies every ds:Signature of the document with `publicKey` (the key from the IdP metadata, never the KeyInfo of
 * the message) and returns, per signature, its method and the ID of the element it signs.
 */
export function verifySignatures(xml, publicKey) {
  const doc = parse(xml);
  return elements(doc, ns.ds, 'Signature').map((signature) => {
    const sig = signedXml({ publicCert: publicKey });
    sig.loadSignature(signature);
    // checkSignature throws on a bad signature value but only returns false when a reference digest does not match
    if (sig.checkSignature(xml) !== true) throw new Error('XML signature references do not validate');
    const [ref] = sig.getReferences();
    const method = elements(signature, ns.ds, 'SignatureMethod')[0].getAttribute('Algorithm');
    const digest = elements(signature, ns.ds, 'DigestMethod')[0].getAttribute('Algorithm');
    return { method, digest, uri: ref.uri, parent: signature.parentNode.localName, signedXml: sig.getSignedReferences()[0] };
  });
}

/** Signing keys published in the IdP metadata, as Node KeyObjects parsed from their X.509 certificates. */
export async function idpMetadata(realm) {
  const res = await fetch(`${KEYCLOAK_URL}/realms/${realm}/protocol/saml/descriptor`);
  const xml = await res.text();
  const doc = parse(xml);
  const certificates = elements(doc, ns.md, 'KeyDescriptor')
    .filter((kd) => (kd.getAttribute('use') || 'signing') === 'signing')
    .map((kd) => {
      const keyName = elements(kd, ns.ds, 'KeyName')[0]?.textContent;
      const b64 = elements(kd, ns.ds, 'X509Certificate')[0].textContent.replace(/\s+/g, '');
      const cert = new crypto.X509Certificate(Buffer.from(b64, 'base64'));
      return { keyName, cert, publicKey: cert.publicKey };
    });
  return { xml, certificates };
}

function authnRequestXml(realm, id = `_${crypto.randomUUID()}`) {
  return `<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"`
    + ` ID="${id}" Version="2.0" IssueInstant="${new Date().toISOString()}"`
    + ` Destination="${KEYCLOAK_URL}/realms/${realm}/protocol/saml"`
    + ` ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" AssertionConsumerServiceURL="${ACS_URL}">`
    + `<saml:Issuer>${SP_ENTITY_ID}</saml:Issuer></samlp:AuthnRequest>`;
}

/** Signs an AuthnRequest (enveloped, exclusive C14N, SHA-512) with a PQ private key; signature after the Issuer. */
export function signAuthnRequest(xml, privateKey, alg) {
  const sig = signedXml({ privateKey, signatureAlgorithm: PQ_XML_ALGS[alg].uri, canonicalizationAlgorithm: EXC_C14N });
  sig.addReference({ xpath: "/*[local-name(.)='AuthnRequest']", digestAlgorithm: SHA512, transforms: [ENVELOPED, EXC_C14N] });
  sig.computeSignature(xml, { location: { reference: "/*[local-name(.)='AuthnRequest']/*[local-name(.)='Issuer']", action: 'after' } });
  return sig.getSignedXml();
}

/** SP key pair and self-signed certificate (OpenSSL CLI: Node cannot issue certificates). */
export function spCredentials(keyType) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'saml-sp-'));
  const key = path.join(dir, 'key.pem');
  const cert = path.join(dir, 'cert.pem');
  execFileSync(process.env.OPENSSL ?? 'openssl', ['req', '-x509', '-newkey', keyType, '-nodes', '-keyout', key, '-out', cert,
    '-subj', '/CN=e2e-saml-sp', '-days', '1'], { stdio: 'pipe' });
  const pem = fs.readFileSync(cert, 'ascii');
  const result = {
    privateKey: crypto.createPrivateKey(fs.readFileSync(key)),
    certificate: new crypto.X509Certificate(pem),
    certificateBase64: pem.replace(/-----[^-]+-----|\s+/g, ''),
  };
  fs.rmSync(dir, { recursive: true, force: true });
  return result;
}

/**
 * Catches the browser's POST of the SAMLResponse to the ACS by request interception (nothing listens on the ACS URL):
 * the request is answered in the browser, so the page never waits on a real server.
 */
async function interceptAcs(page, timeoutMs) {
  let timer;
  const promise = new Promise((resolve, reject) => {
    page.on('request', async (req) => {
      if (!req.url().startsWith(ACS_URL)) {
        await req.continue().catch(() => {}); // interception may already be off while the page is left
        return;
      }
      try {
        const body = req.postData() ?? await req.fetchPostData();
        await req.respond({ status: 200, contentType: 'text/plain', body: 'ok' });
        resolve(new URLSearchParams(body));
      } catch (e) {
        reject(e);
      }
    });
    timer = setTimeout(() => reject(new Error(`no POST to ${ACS_URL} within ${timeoutMs} ms`)), timeoutMs);
  });
  promise.catch(() => {}); // a flow expected to fail never awaits it
  await page.setRequestInterception(true);
  return { promise, cancel: () => clearTimeout(timer) };
}

/**
 * SP-initiated login in a fresh browser context. Without `signWith`, the AuthnRequest goes over the redirect binding
 * unsigned; with `signWith = { privateKey, alg }`, it is signed (XML signature) and sent over the POST binding, after
 * `tamper` (identity by default) has been applied to the signed XML.
 * Returns the decoded SAMLResponse, or the text of the page where the flow stopped when `expectError` is set.
 */
export async function samlLogin(browser, realm, { signWith, tamper = (x) => x, expectError = false, relayState = 'rs-e2e' } = {}) {
  const context = await browser.createBrowserContext();
  let acs;
  let page;
  try {
    page = await context.newPage();
    acs = await interceptAcs(page, expectError ? 5000 : 30000);
    const endpoint = `${KEYCLOAK_URL}/realms/${realm}/protocol/saml`;
    if (signWith) {
      const signed = tamper(signAuthnRequest(authnRequestXml(realm), signWith.privateKey, signWith.alg));
      const html = `<form method="POST" action="${endpoint}"><input type="hidden" name="SAMLRequest" value="${Buffer.from(signed).toString('base64')}">`
        + `<input type="hidden" name="RelayState" value="${relayState}"></form>`;
      await page.setContent(html);
      await Promise.all([page.waitForNavigation(), page.evaluate(() => document.forms[0].submit())]);
    } else {
      const deflated = zlib.deflateRawSync(Buffer.from(authnRequestXml(realm))).toString('base64');
      await page.goto(`${endpoint}?${new URLSearchParams({ SAMLRequest: deflated, RelayState: relayState })}`);
    }
    if (expectError) {
      const login = await page.waitForSelector('#username', { timeout: 5000 }).catch(() => null);
      if (login) throw new Error('the request was accepted (login form shown)');
      return { errorText: await page.evaluate(() => document.body.innerText) };
    }
    await page.waitForSelector('#username', { timeout: 15000 });
    await page.type('#username', TEST_USER.username);
    await page.type('#password', TEST_USER.password);
    await page.click('#kc-login');
    const form = await acs.promise.catch(async (e) => {
      const text = await page.evaluate(() => document.body?.innerText ?? '').catch(() => '');
      throw new Error(`${e.message}; page says: ${text.slice(0, 300)}`);
    });
    return { xml: Buffer.from(form.get('SAMLResponse'), 'base64').toString('utf8'), relayState: form.get('RelayState') };
  } finally {
    acs?.cancel();
    // Pending intercepted requests (the ACS page's sub-resources) can block closing the context: stop intercepting
    // and leave the page first.
    await page?.setRequestInterception(false).catch(() => {});
    await page?.goto('about:blank').catch(() => {});
    await context.close();
  }
}

/** NameID and attributes of the (single) assertion. */
export function assertionInfo(xml) {
  const doc = parse(xml);
  const [assertion] = elements(doc, ns.saml, 'Assertion');
  return {
    id: assertion.getAttribute('ID'),
    nameId: elements(assertion, ns.saml, 'NameID')[0]?.textContent,
    issuer: elements(assertion, ns.saml, 'Issuer')[0]?.textContent,
  };
}

/** SAML client of the e2e SP. */
export function samlClient(attributes = {}) {
  return {
    clientId: SP_ENTITY_ID, protocol: 'saml', enabled: true, frontchannelLogout: false,
    redirectUris: ['http://localhost:3999/*'],
    attributes: {
      saml_assertion_consumer_url_post: ACS_URL,
      'saml.server.signature': 'true', 'saml.assertion.signature': 'true', 'saml.client.signature': 'false',
      'saml.signature.algorithm': 'MLDSA_87', 'saml.signing.canonicalization.method': EXC_C14N,
      'saml_name_id_format': 'username', 'saml.force.name.id.format': 'true',
      'saml.server.signature.keyinfo.xmlSigKeyInfoKeyNameTransformer': 'KEY_ID',
      ...attributes,
    },
  };
}
