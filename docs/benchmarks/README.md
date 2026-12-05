# Measurements: latencies and sizes

Two reproducible sources of measurements:

| Command | What it measures | Result |
|---|---|---|
| `make bench` | Latency of key generation, signing, verification, encapsulation and decapsulation; sizes of keys, JWS, JWK and JWE. `pqc-common` code, image JVM (Temurin 25.0.5) | [`results.md`](results.md) |
| `e2e/tests/20-sizes.test.js` (in `make e2e`) | Sizes of the artefacts produced by a real Keycloak (tokens, JWKS, logout URL, cookies), and HTTP status codes against Keycloak's limits | `e2e/reports/sizes.md`, copied below |

**Method.** `pqc-bench` is not JMH: JMH's annotation processor is not part of the build. Each operation is warmed up
for half of the budget (1.5 s by default), then timed call by call with `System.nanoTime()` until the budget runs out.
The table gives the median and the 95th percentile. This method is good enough to compare algorithms with each other on
the same machine, not to publish absolute figures to the microsecond. The reference measurements were taken on an Apple
Silicon development machine (Docker Desktop, Linux aarch64, 10 visible cores). On an x86-64 server, the orders of
magnitude are the same, but the ratios may vary.

## Latencies

Full figures in [`results.md`](results.md). Medians per operation, on one core:

| Operation | Classical | Post-quantum |
|---|---|---|
| Sign a token | RS256 583 µs, ES256 86 µs, ES384 552 µs | ML-DSA-44 67 µs, ML-DSA-87 139 µs, **ML-DSA-87-ES384 410 µs**, SLH-DSA-128s 409 ms |
| Verify a token | RS256 24 µs, ES256 299 µs, ES384 1,009 µs | ML-DSA-44 25 µs, ML-DSA-87 63 µs, **ML-DSA-87-ES384 264 µs**, SLH-DSA-128s 387 µs |
| Generate a realm key | RSA-2048 45 ms | ML-DSA-87 109 µs, ML-DSA-87-ES384 738 µs, SLH-DSA-128s 128 ms |
| Encrypt to the client (encapsulation) | — | ML-KEM-1024 33 µs, X-Wing 83 µs, **ML-KEM-1024 + P-384 614 µs**, FrodoKEM-1344-SHAKE 7.5 ms |
| Decrypt a request object (decapsulation) | — | ML-KEM-1024 71 µs, **ML-KEM-1024 + P-384 628 µs**, FrodoKEM-976-SHAKE 10 ms, FrodoKEM-1344-AES 30 ms |

Takeaways:

- **ML-DSA costs nothing in CPU.** With the JDK 25 native implementation (`SUN` provider), ML-DSA-87 signs four times
  faster than RS256 and verifies almost as fast. Key generation is almost instantaneous, where RSA-2048 takes 45 ms.
- **The `ML-DSA-87-ES384` composite default costs what its ECDSA half costs.** It is still faster than RS256 at
  signing. The ECDSA component goes through BouncyCastle, which is faster here than the JDK's P-384 implementation
  (ES384 alone: 1 ms to verify).
- About 2,400 composite signatures per second and per core. That is far below the other costs of a sign-in: password
  hashing alone weighs tens of milliseconds.
- **SLH-DSA signs in 0.4 to 0.7 s ("s" variants).** This is not usable to sign tokens on the fly, and it caps a realm
  at a few tokens per second and per core. Verification stays fast (under 2 ms). These algorithms are meant for rare
  signatures.
- **KEMs**: ML-KEM and X-Wing are negligible. The `HPKE-10-KE` hybrid default is dominated by the P-384 ECDH (0.6 ms).
  FrodoKEM costs 10 to 30 ms per decryption, because the key pair is regenerated from the seed on every use
  (ADR 0012). That is 150 to 400 times ML-KEM, acceptable for occasional encrypted request objects, but a
  denial-of-service lever if an endpoint accepts unauthenticated FrodoKEM JWEs.
- The SHAKE variants of FrodoKEM are 1.5 times faster than the AES variants on ARM, where the JDK does not accelerate
  the AES that BouncyCastle uses for the matrix expansion. On x86-64 with AES-NI, the gap may reverse.

## Sizes and HTTP limits

Measured on Keycloak 26.8.2 (test realm, access token with the default scopes, in characters):

| Algorithm | Access token | ID token | Refresh token | JWKS entry | GET logout URL | userinfo | GET logout | POST logout |
|---|--:|--:|--:|--:|--:|:-:|:-:|:-:|
| `RS256` | 1371 | 1030 | 713 | 1475 | 1112 | 200 | 200 | 200 |
| `ES384` | 1157 | 829 | 713 | 246 | 911 | 200 | 200 | 200 |
| `ML-DSA-44` | 4272 | 3925 | 724 | 7158 | 4011 | 200 | 200 | 200 |
| `ML-DSA-65` | 5457 | 5124 | 724 | 10051 | 5210 | 200 | 200 | 200 |
| `ML-DSA-87` | 7215 | 6896 | 724 | 13512 | 6982 | 200 | 200 | 200 |
| `ML-DSA-87-ES384` | 7376 | 7035 | 740 | 13932 | 7127 | 200 | 200 | 200 |
| `SLH-DSA-SHA2-128s` | 11552 | 11195 | 745 | 11015 | 11289 | 200 | 200 | 200 |
| `SLH-DSA-SHA2-256s` | 40800 | 40471 | 745 | 40350 | 40565 | 200 | 414 | 200 |
| `SLH-DSA-SHAKE-256f` | 67556 | 67225 | 748 | 67107 | 67320 | 431 | 414 | 200 |

Keycloak 26.8.2 sets its own Quarkus limits (the server's `application.properties`):

| Limit | Value | Measured consequence |
|---|--:|---|
| `quarkus.http.limits.max-initial-line-length` | 32,779 B | GET logout with `id_token_hint` fails with **414** from SLH-DSA-256s onwards (40 KB URL) |
| `quarkus.http.limits.max-header-size` | 65,535 B | An SLH-DSA-SHAKE-256f access token (67 KB) is refused with **431** on userinfo |
| `quarkus.http.limits.max-form-attribute-size` | 131,072 B | POST logout works for every algorithm |

Takeaways:

- **ML-DSA and composites fit everywhere.** An `ML-DSA-87-ES384` access token (project default) is about 7.4 KB, 5.4
  times an RS256 token. It fits within the 8 KB header line limit of many proxies (`large_client_header_buffers 4 8k`
  in nginx, for example), but with little margin: `Authorization: Bearer ` plus the token comes to about 7.4 KB.
- **SLH-DSA-128s (11.5 KB)** exceeds those 8 KB: the proxy limit has to be raised.
- **Level 5 SLH-DSA is not meant for tokens.** SLH-DSA-256s tokens break GET logout, and SLH-DSA-256f tokens exceed
  Keycloak's own header limit. These algorithms are for root keys, long-term signatures and metadata, not for access
  tokens (see the [SLH-DSA guide](../guides/signatures-slh-dsa.md)).
- **The refresh token does not grow.** It is signed by the realm's internal HS512 key, whatever the algorithm chosen.
  The `KEYCLOAK_IDENTITY` session cookie is in the same situation (checked by the e2e test). Browser cookies therefore
  keep their size.
- **The JWKS entry is dominated by `x5c`.** Keycloak publishes the key's self-signed certificate, itself signed with
  the same algorithm: public key, plus signature, plus X.509 envelope. An ML-DSA-87 entry is 13.5 KB, against 3.5 KB
  for the JWK alone.

## Configuration recommendations

| Component | Setting | Recommended value |
|---|---|---|
| Keycloak | None for ML-DSA and composites | Default limits are enough |
| Clients (RP) | RP-initiated logout | Prefer **POST** (`id_token_hint` in a form) beyond ML-DSA |
| Envoy | `max_request_headers_kb` | 60 KB by default, enough. The repository's compose stack sets 96 KB |
| nginx | `large_client_header_buffers` | `4 16k` for ML-DSA and composites, `4 32k` for SLH-DSA-128s |
| Resource servers (Quarkus, Spring, Node) | Maximum header size | At least 16 KB. Node accepts 16 KB by default (`--max-http-header-size`), Tomcat 8 KB (`maxHttpHeaderSize`, to be raised) |
| Application cookies | Storing a token in a cookie | Avoid it: browsers limit a cookie to 4 KB |
