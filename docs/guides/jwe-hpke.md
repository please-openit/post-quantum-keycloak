# Post-quantum JWE encryption (HPKE)

Keycloak encrypts ID tokens, userinfo responses and authorization responses (JARM) to the client's public key, and
decrypts the request objects that clients encrypt to the realm. This module adds the JWE HPKE algorithms with a
post-quantum KEM of draft-ietf-jose-hpke-pq-pqt-02, in *Key Encryption* mode
([ADR 0005](../architecture/0005-jwe-hpke-mode-key-encryption.md), [ADR 0011](../architecture/0011-jwe-hpke-implementation.md)).

| `alg` | KEM | Level | `ek` (B) | Note |
|---|---|---|---|---|
| **`HPKE-10-KE`** | ML-KEM-1024 + P-384 | 5 | 1,665 | **Project default** (hybrid, CNSA 2.0 for the PQ part) |
| `HPKE-8-KE` | ML-KEM-768 + P-256 | 3 | 1,153 | Hybrid |
| `HPKE-9-KE` | X-Wing (ML-KEM-768 + X25519) | 3 | 1,120 | Hybrid, the most compact |
| `HPKE-13-KE` | ML-KEM-1024 | 5 | 1,568 | PQ only |
| `HPKE-12-KE` | ML-KEM-768 | 3 | 1,088 | PQ only |
| `HPKE-X-FRODO1344-SHAKE-KE`, `HPKE-X-FRODO1344-AES-KE` | FrodoKEM-1344 | 5 | 21,696 | **Experimental**, unstructured lattices |
| `HPKE-X-FRODO976-SHAKE-KE`, `HPKE-X-FRODO976-AES-KE` | FrodoKEM-976 | 3 | 15,792 | **Experimental** |

All of them use HPKE with SHAKE256 and AES-256-GCM to encrypt the CEK. The content is encrypted with the chosen `enc`
(`A256GCM` recommended; `A128CBC-HS256` etc. also work). The protected header carries `ek`, the encapsulated secret;
it is therefore authenticated by the content AEAD.

## FrodoKEM (experimental)

These algorithms provide the "outside structured lattices" alternative recommended by the CIRG, the BSI and ANSSI
([ADR 0012](../architecture/0012-jwe-frodokem.md)). Their identifiers are **private to the project** (no IETF
registration), and a client has to use `pqc-common` or reimplement the construction of the ADR. On the realm side, the
`hpke-generated` key only stores its 32-byte seed: the FrodoKEM private key (43 KB) would not fit in a component's
configuration. The key pair is regenerated deterministically.

The sizes are large:

- about 29 KB per key in the JWKS;
- encrypted ID token: 29 KB or more;
- encrypted request object: about 30 KB, to be sent with POST, PAR or `request_uri`.

AES and SHAKE only differ in how the public matrix is generated. SHAKE is faster without AES-NI, AES is faster with it.

## Encrypting tokens to a client

1. The client publishes an AKP encryption key in its JWKS (`jwks.url` or `jwks.string`):

   ```json
   { "kty": "AKP", "alg": "HPKE-10-KE", "use": "enc", "kid": "…", "pub": "<HPKE public key, base64url>" }
   ```

   `pub` is the HPKE serialization of the public key (for hybrids: ML-KEM key ‖ uncompressed point); the client's
   private key is a seed (`priv`, 32 bytes for hybrids and X-Wing, 64 for ML-KEM).
2. *Clients → client → Advanced → Fine grain OpenID Connect configuration*:
   - *ID token encryption key management algorithm*: `HPKE-10-KE`;
   - *ID token encryption content encryption algorithm*: `A256GCM`;
   - same for userinfo (signature **and** encryption: userinfo is a JWS nested in the JWE) and for authorization
     responses (JARM).

The access token stays a signed JWT (it is meant for resource servers, not for the client).

## Request objects encrypted to the realm

1. Add an *hpke-generated* realm key (*Realm settings → Keys → Add provider*), algorithm `HPKE-10-KE`. It shows up in
   `/protocol/openid-connect/certs` with `use: enc`.
2. On the client: *Request object encryption algorithm* `HPKE-10-KE`, *Request object content encryption algorithm*
   `A256GCM`, and a signature algorithm (for example `ML-DSA-65`).
3. The client signs the request object, then encrypts it to the `enc` key of the realm's JWKS (`kid` in the header).
   An encrypted request object easily reaches 8 to 10 KB: send it with **POST** to the authorization endpoint, through
   PAR or with `request_uri` (a GET URL of that size exceeds the request line limit of Quarkus and of most proxies).

**Warning: upstream behaviour.** `request.object.encryption.alg` does not make encryption mandatory. Keycloak checks
the algorithm *if* the request object is a JWE, but always accepts a request object that is only signed. The
`15-jwe-hpke` e2e test pins this behaviour. Requiring confidentiality currently takes a client-side control or a change
in Keycloak.

## Independent verification

- `e2e/lib/hpke.js`: HPKE and JWE HPKE rewritten in JavaScript (noble KEMs, SHAKE from @noble/hashes, Node AES-GCM),
  validated by the drafts' vectors (`06-hpke-vectors`).
- `15-jwe-hpke`: ID tokens encrypted with the five algorithms, decrypted in JavaScript, then composite signature
  verified; signed and encrypted userinfo (X-Wing); request object signed with ML-DSA-65 and encrypted to the realm
  (applied: `login_hint` pre-fills the form); refusal of a foreign key, of another HPKE algorithm and of an altered
  ciphertext.
- `16-jwe-frodokem`: ID tokens encrypted with the four FrodoKEM variants, plus a request object encrypted to a
  FrodoKEM-1344 realm key. The KEM runs on BouncyCastle through `e2e/tools/FrodoKem.java`, which rewrites the seed
  derivation. HPKE and JWE stay in JavaScript. The test also checks that the stored configuration stays under 2000
  characters and that the admin API does not return the seed.
- In Java: `FrodoKemHpkeTest` (known answers of the seed derivation, sizes, implicit rejection), `HpkeTest` (hpke-pq
  and JOSE vectors) and `HpkeKeycloakJweTest` (JOSE vectors decrypted by Keycloak's `JWE` class, every `enc`).

## Use from a Java application

`pqc-common` can be used as a client-side library:

```java
HpkeKeys.HpkePrivateKey key = HpkeKeys.generate(HpkeAlgorithm.HPKE_10_KE, new SecureRandom());
String jwe = HpkeJwe.encrypt(payload, key.publicKey(), kid, "A256GCM", new SecureRandom());
byte[] clear = HpkeJwe.decrypt(jwe, key).plaintext();
```

`HpkeJwe` also handles the integrated mode (`HPKE-10`, without `enc`), which Keycloak does not expose.

## Limitations

- No PSK mode (`psk_id`), no classical HPKE suites (`HPKE-0…7`), no multi-recipient JWE JSON.
- Encrypted JARM: same code path as the ID token (`TokenCategory.AUTHORIZATION_RESPONSE`), not covered by a dedicated
  e2e test.
