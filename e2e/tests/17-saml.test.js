// SAML 2.0 with post-quantum XML signatures (patch 0004, experimental URIs of draft-eastlake-rfc9231bis-xmlsec-uris).
// The test acts as the SP: Puppeteer logs in, the SAMLResponse posted to the ACS is verified with xml-crypto
// (exclusive C14N, SHA-512 references) and OpenSSL through Node (ML-DSA, SLH-DSA), using the keys of the IdP metadata.
import { test, before, after, describe } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createRealm, addKeyProvider, api } from '../lib/admin.js';
import { launchBrowser, fetchJwks } from '../lib/oidc.js';
import { idpMetadata, verifySignatures, samlLogin, samlClient, assertionInfo, spCredentials, PQ_XML_ALGS, SP_ENTITY_ID } from '../lib/saml.js';
import { KEYCLOAK_URL, TEST_USER } from '../lib/config.js';

const realm = 'e2e-saml';
const RSA_SHA256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';

describe('SAML with post-quantum XML signatures', () => {
  let browser;
  let metadata;
  let clientUuid;

  async function configureClient(attributes) {
    await api('PUT', `/realms/${realm}/clients/${clientUuid}`, { ...samlClient(attributes), id: clientUuid });
  }

  const keyOfType = (type) => metadata.certificates.find((c) => c.publicKey.asymmetricKeyType === type);

  before(async () => {
    browser = await launchBrowser();
    await createRealm(realm);
    await addKeyProvider(realm, 'ml-dsa-generated', { algorithm: 'ML-DSA-87' });
    await addKeyProvider(realm, 'slh-dsa-generated', { algorithm: 'SLH-DSA-SHAKE-128s' });
    await api('POST', `/realms/${realm}/clients`, samlClient());
    [{ id: clientUuid }] = await api('GET', `/realms/${realm}/clients?clientId=${encodeURIComponent(SP_ENTITY_ID)}`);
    metadata = await idpMetadata(realm);
  });
  after(async () => browser?.close());

  test('IdP metadata publishes the ML-DSA-87 and SLH-DSA certificates (parsed and self-signature checked by OpenSSL)', async () => {
    const jwks = await fetchJwks(realm);
    for (const [type, alg] of [['ml-dsa-87', 'ML-DSA-87'], ['slh-dsa-shake-128s', 'SLH-DSA-SHAKE-128s']]) {
      const k = keyOfType(type);
      assert.ok(k, `${type} certificate in the metadata`);
      assert.ok(k.cert.verify(k.publicKey), `${type} certificate self-signature`);
      const jwk = jwks.keys.find((x) => x.alg === alg);
      assert.equal(k.keyName, jwk.kid, 'KeyName is the JWKS kid');
    }
    assert.ok(keyOfType('rsa'), 'the classical RSA key stays published');
  });

  for (const [alg, keyType] of [['MLDSA_87', 'ml-dsa-87'], ['SLHDSA_SHAKE_128S', 'slh-dsa-shake-128s']]) {
    test(`${alg}: response and assertion signed, verified independently`, async () => {
      await configureClient({ 'saml.signature.algorithm': alg });
      const { xml, relayState } = await samlLogin(browser, realm);
      assert.equal(relayState, 'rs-e2e');
      const info = assertionInfo(xml);
      assert.equal(info.nameId, TEST_USER.username);
      assert.equal(info.issuer, `${KEYCLOAK_URL}/realms/${realm}`);

      const signatures = verifySignatures(xml, keyOfType(keyType).publicKey);
      assert.equal(signatures.length, 2, 'response and assertion signatures');
      for (const s of signatures) {
        assert.equal(s.method, PQ_XML_ALGS[alg].uri);
        assert.equal(s.digest, 'http://www.w3.org/2001/04/xmlenc#sha512');
      }
      const assertionSig = signatures.find((s) => s.parent === 'Assertion');
      assert.equal(assertionSig.uri, `#${info.id}`, 'the assertion signature covers the assertion');
      assert.ok(signatures.find((s) => s.parent === 'Response'));
    });
  }

  describe('the independent verifier rejects what it must (ML-DSA-87 response)', () => {
    let xml;
    before(async () => {
      await configureClient({ 'saml.signature.algorithm': 'MLDSA_87' });
      ({ xml } = await samlLogin(browser, realm));
    });

    test('modified NameID', () => {
      const forged = xml.replace(new RegExp(`(<saml:NameID[^>]*>)${TEST_USER.username}<`), '$1mallory<');
      assert.notEqual(forged, xml);
      assert.throws(() => verifySignatures(forged, keyOfType('ml-dsa-87').publicKey));
    });

    test('another ML-DSA-87 key, and a key of another type', () => {
      const { publicKey } = crypto.generateKeyPairSync('ml-dsa-87');
      assert.throws(() => verifySignatures(xml, publicKey));
      assert.throws(() => verifySignatures(xml, keyOfType('slh-dsa-shake-128s').publicKey), /key type/);
    });

    test('signature method rewritten to ML-DSA-65', () => {
      const forged = xml.replaceAll(PQ_XML_ALGS.MLDSA_87.uri, PQ_XML_ALGS.MLDSA_65.uri);
      assert.throws(() => verifySignatures(forged, keyOfType('ml-dsa-87').publicKey));
    });
  });

  describe('AuthnRequest signed by the SP with ML-DSA-65 (POST binding), validated by Keycloak', () => {
    const sp = spCredentials('ml-dsa-65');

    before(async () => {
      await configureClient({
        'saml.signature.algorithm': 'MLDSA_87', 'saml.client.signature': 'true', 'saml.signing.certificate': sp.certificateBase64,
      });
    });

    test('a request signed with the registered key is accepted', async () => {
      const { xml } = await samlLogin(browser, realm, { signWith: { privateKey: sp.privateKey, alg: 'MLDSA_65' } });
      assert.equal(assertionInfo(xml).nameId, TEST_USER.username);
    });

    test('a request signed with another ML-DSA-65 key is refused', async () => {
      const { privateKey } = crypto.generateKeyPairSync('ml-dsa-65');
      const { errorText } = await samlLogin(browser, realm, { signWith: { privateKey, alg: 'MLDSA_65' }, expectError: true });
      assert.match(errorText, /invalid|signature|request/i);
    });

    test('a request modified after signing is refused (reference digest)', async () => {
      const tamper = (xml) => xml.replace(/IssueInstant="[^"]+"/, `IssueInstant="${new Date(Date.now() + 1000).toISOString()}"`);
      const { errorText } = await samlLogin(browser, realm, { signWith: { privateKey: sp.privateKey, alg: 'MLDSA_65' }, tamper, expectError: true });
      assert.match(errorText, /invalid|signature|request/i);
    });

    test('an unsigned request is refused when the client requires signatures', async () => {
      const { errorText } = await samlLogin(browser, realm, { expectError: true });
      assert.match(errorText, /invalid|signature|request/i);
    });
  });

  test('classical RSA_SHA256 clients keep working (JSR-105 path unchanged)', async () => {
    await configureClient({ 'saml.signature.algorithm': 'RSA_SHA256' });
    const { xml } = await samlLogin(browser, realm);
    const signatures = verifySignatures(xml, keyOfType('rsa').publicKey);
    assert.equal(signatures.length, 2);
    assert.ok(signatures.every((s) => s.method === RSA_SHA256));
  });
});
