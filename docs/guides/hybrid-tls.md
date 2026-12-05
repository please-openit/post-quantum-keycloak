# Hybrid post-quantum TLS 1.3

The TLS channel protects every exchange with Keycloak: passwords, codes, tokens and cookies. An attacker who records
this traffic today can decrypt it tomorrow if they break the key exchange (*harvest now, decrypt later*). It is
therefore the first surface to migrate, and the simplest: a hybrid ML-KEM + ECDH key exchange (RFC 10024) is enough,
with no certificate change.

This guide covers three TLS endpoints:

| Where | Stack | Post-quantum groups available | Port in the compose stack |
|---|---|---|---|
| Keycloak / Quarkus | JSSE, JDK 25.0.5 (JEP 527 backport) | `X25519MLKEM768` | 8443 |
| Envoy 1.40 | BoringSSL | `X25519MLKEM768`, `MLKEM1024` | 9443 (hybrid preferred), 9444 (PQ only) |
| Envoy Gateway (Kubernetes) | Envoy / BoringSSL, `ClientTrafficPolicy` | same as Envoy | 10443 (kind) |

Certificates stay ECDSA P-384: neither JSSE nor BoringSSL signs with ML-DSA in TLS yet (draft-ietf-tls-mldsa in Last
Call). Server authentication therefore stays classical. It only protects against an attacker who is active at
connection time, which leaves time to migrate it later.

## Measured behaviour

The e2e tests (`e2e/tests/19-tls-hybrid.test.js`) check every row of this table with `openssl s_client -groups`
(OpenSSL 3.6). OpenSSL prints `Negotiated TLS1.3 group` for post-quantum groups and `Peer Temp Key` for classical ones.

| Client offers | Keycloak :8443 | Envoy :9443 | Envoy :9444 |
|---|---|---|---|
| `X25519MLKEM768` | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| `X25519MLKEM768:X25519` (browser order) | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 |
| `X25519:X25519MLKEM768` | **X25519** | X25519MLKEM768 | X25519MLKEM768 |
| `X25519` alone | X25519 | X25519 | refused (alert 40) |
| `MLKEM1024` | refused | — | MLKEM1024 |
| `SecP384r1MLKEM1024` | refused | refused | refused |

Three takeaways:

- **The JDK has no server-side group preference.** It keeps the key share sent first by the client if it belongs to
  the allowed groups, without a *HelloRetryRequest* to a hybrid group. BoringSSL, on the contrary, applies the order of
  `ecdh_curves`. In practice, Chrome, Firefox, Safari, curl 8.x and Node send `X25519MLKEM768` first, and get the
  hybrid group everywhere. Imposing it on a client that offers X25519 first takes strict mode (below) or an Envoy in
  front.
- **The JDK 25 backport only contains `X25519MLKEM768`.** `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` are expected
  with JDK 27; `jdk.tls.namedGroups` does not accept them on 25.0.5.
- **BoringSSL offers `MLKEM1024` alone, but not `SecP384r1MLKEM1024`.** A strict CNSA 2.0 profile (ML-KEM-1024 alone)
  is therefore possible behind Envoy, but not in Keycloak.

## Keycloak / Quarkus directly

```yaml
KC_HTTPS_CERTIFICATE_FILE: /opt/keycloak/conf/tls/server.pem
KC_HTTPS_CERTIFICATE_KEY_FILE: /opt/keycloak/conf/tls/server-key.pem
KC_HTTPS_PROTOCOLS: TLSv1.3
KC_HTTP_MANAGEMENT_SCHEME: http
JAVA_OPTS_APPEND: -Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1,secp384r1
```

- `X25519MLKEM768` is already enabled by default in JDK 25.0.5. The `jdk.tls.namedGroups` property sets the order and
  makes the configuration explicit.
- **Strict post-quantum mode**: `-Djdk.tls.namedGroups=X25519MLKEM768`. A purely classical client then fails the
  handshake. A client that offers X25519 first but knows the hybrid group receives a *HelloRetryRequest* and switches.
- `KC_HTTP_MANAGEMENT_SCHEME=http` keeps the management interface (health, metrics, port 9000) on HTTP. Otherwise it
  inherits the TLS of the main listener, and the container health check fails.
- `KC_HTTPS_PROTOCOLS=TLSv1.3`: hybrid groups only exist in TLS 1.3.

Java clients calling Keycloak (adapters, back ends) on JDK 25.0.5 or later negotiate the hybrid group without any
configuration. On an older JDK, BCJSSE 1.87 offers `X25519MLKEM768` by default.

## Envoy 1.40 in front of Keycloak

`deploy/compose/envoy/envoy.yaml` defines two listeners:

```yaml
# :9443 hybrid preferred
tls_params:
  tls_minimum_protocol_version: TLSv1_3
  ecdh_curves: [X25519MLKEM768, X25519, P-256, P-384]

# :9444 post-quantum only
tls_params:
  tls_minimum_protocol_version: TLSv1_3
  ecdh_curves: [X25519MLKEM768, MLKEM1024]
```

- **Header limits**: an ML-DSA-87 + ES384 access token is about 6.5 KB and fits in a single `Authorization` header.
  Envoy's default limit (60 KB) is enough. The compose stack raises it to 96 KB (`max_request_headers_kb`) to leave
  room for session cookies and GET `id_token_hint` parameters. The e2e test calls userinfo through the PQ-only
  listener with such a token.
- **Host name**: Envoy forwards to `keycloak:8080` over HTTP. `KC_HOSTNAME` must reflect the public URL (here
  `http://localhost:8080`, so that the token issuer is the same on every demo port). In production, set the public
  HTTPS URL and `KC_PROXY_HEADERS=xforwarded`.

## Envoy Gateway on Kubernetes (kind)

`deploy/k8s/` contains a complete demo:

- `kind-config.yaml`: `keycloak-pqc` cluster, host port 10443 to NodePort 30443;
- `keycloak.yaml`: Keycloak PQC (image loaded into kind) and PostgreSQL, over HTTP inside the cluster;
- `gateway.yaml`: `GatewayClass`, `EnvoyProxy` (NodePort service), HTTPS `Gateway`, `HTTPRoute`, and the
  `ClientTrafficPolicy` that sets the groups:

  ```yaml
  kind: ClientTrafficPolicy
  spec:
    targetRefs: [{ group: gateway.networking.k8s.io, kind: Gateway, name: keycloak }]
    tls:
      minVersion: "1.3"
      ecdhCurves: [X25519MLKEM768, X25519, P-256, P-384]
  ```

- `kind-up.sh`: creates the cluster, installs Envoy Gateway with Helm (`EG_VERSION`, `v1.6.0` by default), loads the
  image, creates the TLS secret from the test PKI, then applies the manifests.

```bash
make image k8s-up   # kind cluster, Envoy Gateway, Keycloak, Gateway on https://localhost:10443
make k8s-e2e        # e2e/k8s/envoy-gateway.test.js
make k8s-down       # deletes the cluster
```

Prerequisites: kind, kubectl and helm. The `e2e/k8s/envoy-gateway.test.js` test lives outside `e2e/tests/`, so that
`make e2e` does not depend on kind. It checks:

- that X25519MLKEM768 is negotiated;
- that the server imposes it even when the client offers X25519 first, like Envoy in the compose stack and unlike the
  JDK;
- the classical fallback to X25519 and P-384;
- the refusal of groups absent from `ecdhCurves` (MLKEM1024, SecP384r1MLKEM1024);
- the HTTPS issuer published by Keycloak behind the Gateway;
- a composite `ML-DSA-87-ES384` access token accepted by userinfo through the Gateway.

Versions checked: kind v0.33.0 (Kubernetes 1.37.0), Envoy Gateway v1.6.0, which deploys the
`envoyproxy/envoy:distroless-v1.36.2` proxy.

**The `ClientTrafficPolicy` is required.** Without it, the proxy deployed by Envoy Gateway v1.6.0 offers no hybrid
group at all. A client that only offers X25519MLKEM768 then fails the handshake, and a client that offers both gets
X25519. This behaviour was checked by deleting the policy.

## Checking a deployment

```bash
openssl s_client -connect auth.example.com:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -E 'Negotiated TLS1.3 group|Verify return code'
```

- OpenSSL 3.5 or later is required. A failed handshake prints `Negotiated TLS1.3 group: <NULL>`.
- In Chrome: *DevTools → Security*, "Key exchange" must show `X25519MLKEM768`.
- Node (`tls.connect`) does not expose the negotiated group: `getEphemeralKeyInfo()` returns `{}` with hybrid TLS 1.3.
  Node 25 still negotiates the hybrid group by default, as its connection to the PQ-only listener shows.

## Limitations

- Classical server authentication (ECDSA certificates): no ML-DSA certificate in TLS before draft-ietf-tls-mldsa and
  its support in JSSE and BoringSSL.
- No `SecP384r1MLKEM1024` (the level 5 hybrid recommended by the NSA and the CIRG), neither in JDK 25 nor in
  BoringSSL. The best level available is `MLKEM1024` alone, behind Envoy.
- Strict mode breaks old clients (Java < 25.0.5 without BCJSSE, OpenSSL < 3.5, browsers from before 2024). It is
  better enabled first on a separate listener, like port 9444, than on the main entry point.
