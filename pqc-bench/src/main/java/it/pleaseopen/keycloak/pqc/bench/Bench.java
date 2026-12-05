package it.pleaseopen.keycloak.pqc.bench;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Locale;

import it.pleaseopen.keycloak.pqc.common.JcaProviders;
import it.pleaseopen.keycloak.pqc.common.PqAlgorithm;
import it.pleaseopen.keycloak.pqc.common.PqKeyMaterial;
import it.pleaseopen.keycloak.pqc.common.PqKeys;
import it.pleaseopen.keycloak.pqc.common.PqSignatures;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeAlgorithm;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeJwe;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeKem;
import it.pleaseopen.keycloak.pqc.common.hpke.HpkeKeys;

/**
 * Latency and size measurements for every signature and KEM algorithm of the project, next to the classical
 * algorithms Keycloak uses today.
 *
 * <p>Not JMH (its annotation processor is not part of the build): each operation is warmed up for half the time
 * budget, then timed one call at a time with {@link System#nanoTime()} until the budget is spent; the median and the
 * 95th percentile are reported. Results feed a sink so that the JIT cannot drop the calls. Good enough to compare
 * algorithms with each other on one machine, not for absolute figures to the microsecond.
 *
 * <p>Usage: {@code java -Dbench.budgetMs=1500 -cp ... Bench [report.md]}.
 */
public final class Bench {

    /** Representative Keycloak access token claims (password grant, default scopes, two realm roles). */
    static final String ACCESS_TOKEN_CLAIMS = "{\"exp\":1796467200,\"iat\":1796466900,\"auth_time\":1796466899,"
            + "\"jti\":\"onrtac:2b4f8b1e-9c55-4a5e-8a8e-4e0f5d0c7a11\",\"iss\":\"https://auth.example.com/realms/customers\","
            + "\"aud\":\"account\",\"sub\":\"6f1c9a52-3d7e-4b1a-9f0e-2c8d7b5a4e31\",\"typ\":\"Bearer\",\"azp\":\"web-app\","
            + "\"sid\":\"a8c3e1f0-5b2d-4c9a-8e7f-1d6b3a9c0e52\",\"acr\":\"1\",\"allowed-origins\":[\"https://app.example.com\"],"
            + "\"realm_access\":{\"roles\":[\"offline_access\",\"uma_authorization\",\"default-roles-customers\"]},"
            + "\"resource_access\":{\"account\":{\"roles\":[\"manage-account\",\"manage-account-links\",\"view-profile\"]}},"
            + "\"scope\":\"openid email profile\",\"email_verified\":true,\"name\":\"Alice Martin\","
            + "\"preferred_username\":\"alice\",\"given_name\":\"Alice\",\"family_name\":\"Martin\",\"email\":\"alice@example.com\"}";

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final String KID = "Zr0Ab3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4yZ5a";
    private static volatile int sink;

    /** Median and 95th percentile in microseconds. */
    public record Timing(double medianUs, double p95Us, int iterations) {
    }

    public record SignatureRow(String alg, int publicKeyBytes, int signatureBytes, Timing keygen, Timing sign, Timing verify,
            int jwsChars, int jwkChars) {
    }

    public record KemRow(String alg, int publicKeyBytes, int encapsulationBytes, Timing keygen, Timing encapsulate,
            Timing decapsulate, int jweChars) {
    }

    public record Report(List<SignatureRow> signatures, List<KemRow> kems) {
    }

    @FunctionalInterface
    interface Op {
        Object run() throws Exception;
    }

    private final long budgetNanos;
    private final int minIterations;
    private final SecureRandom random = new SecureRandom();

    public Bench(long budgetMillis, int minIterations) {
        this.budgetNanos = budgetMillis * 1_000_000L;
        this.minIterations = minIterations;
    }

    Timing measure(Op op) throws Exception {
        long end = System.nanoTime() + budgetNanos / 2;
        int warm = 0;
        do {
            consume(op.run());
            warm++;
        } while (System.nanoTime() < end && warm < 100_000);
        long[] samples = new long[1024];
        int n = 0;
        end = System.nanoTime() + budgetNanos;
        while (n < minIterations || (System.nanoTime() < end && n < 1_000_000)) {
            long t = System.nanoTime();
            consume(op.run());
            long d = System.nanoTime() - t;
            if (n == samples.length) {
                samples = Arrays.copyOf(samples, n * 2);
            }
            samples[n++] = d;
        }
        long[] s = Arrays.copyOf(samples, n);
        Arrays.sort(s);
        return new Timing(s[n / 2] / 1000.0, s[Math.min(n - 1, (int) Math.ceil(n * 0.95) - 1)] / 1000.0, n);
    }

    private static void consume(Object o) {
        if (o instanceof byte[] b) {
            sink += b.length == 0 ? 0 : b[0];
        } else if (o instanceof Boolean b) {
            sink += b ? 1 : 0;
        } else if (o != null) {
            sink += o.hashCode();
        }
    }

    /** Compact JWS of {@link #ACCESS_TOKEN_CLAIMS} with the given signature length. */
    static int jwsLength(String alg, int signatureBytes) {
        String header = "{\"alg\":\"" + alg + "\",\"typ\":\"JWT\",\"kid\":\"" + KID + "\"}";
        return b64Length(header.getBytes(StandardCharsets.UTF_8).length) + 1
                + b64Length(ACCESS_TOKEN_CLAIMS.getBytes(StandardCharsets.UTF_8).length) + 1 + b64Length(signatureBytes);
    }

    static int b64Length(int bytes) {
        return (bytes * 4 + 2) / 3;
    }

    static String jwsCompact(String alg, byte[] signature) {
        String header = "{\"alg\":\"" + alg + "\",\"typ\":\"JWT\",\"kid\":\"" + KID + "\"}";
        return B64.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "."
                + B64.encodeToString(ACCESS_TOKEN_CLAIMS.getBytes(StandardCharsets.UTF_8)) + "." + B64.encodeToString(signature);
    }

    private static byte[] signingInput(String alg) {
        String header = "{\"alg\":\"" + alg + "\",\"typ\":\"JWT\",\"kid\":\"" + KID + "\"}";
        return (B64.encodeToString(header.getBytes(StandardCharsets.UTF_8)) + "."
                + B64.encodeToString(ACCESS_TOKEN_CLAIMS.getBytes(StandardCharsets.UTF_8))).getBytes(StandardCharsets.US_ASCII);
    }

    private record Classical(String jose, String keyAlg, Object param, String sigAlg) {
    }

    private static final List<Classical> CLASSICAL = List.of(
            new Classical("RS256", "RSA", 2048, "SHA256withRSA"),
            new Classical("PS256", "RSASSA-PSS", 2048, null),
            new Classical("ES256", "EC", "secp256r1", "SHA256withECDSAinP1363Format"),
            new Classical("ES384", "EC", "secp384r1", "SHA384withECDSAinP1363Format"),
            new Classical("EdDSA", "Ed25519", null, "Ed25519"));

    SignatureRow classical(Classical c) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(c.keyAlg());
        if (c.param() instanceof Integer bits) {
            kpg.initialize(bits, random);
        } else if (c.param() instanceof String curve) {
            kpg.initialize(new ECGenParameterSpec(curve), random);
        }
        Timing keygen = measure(kpg::generateKeyPair);
        KeyPair kp = kpg.generateKeyPair();
        byte[] input = signingInput(c.jose());
        Signature signer;
        if (c.sigAlg() == null) {
            signer = Signature.getInstance("RSASSA-PSS");
            signer.setParameter(new java.security.spec.PSSParameterSpec("SHA-256", "MGF1",
                    java.security.spec.MGF1ParameterSpec.SHA256, 32, 1));
        } else {
            signer = Signature.getInstance(c.sigAlg());
        }
        Timing sign = measure(() -> {
            signer.initSign(kp.getPrivate());
            signer.update(input);
            return signer.sign();
        });
        signer.initSign(kp.getPrivate());
        signer.update(input);
        byte[] sig = signer.sign();
        Timing verify = measure(() -> {
            signer.initVerify(kp.getPublic());
            signer.update(input);
            return signer.verify(sig);
        });
        return new SignatureRow(c.jose(), publicKeyBytes(kp.getPublic()), sig.length, keygen, sign, verify,
                jwsCompact(c.jose(), sig).length(), classicalJwk(c.jose(), kp.getPublic()).length());
    }

    private static int publicKeyBytes(PublicKey k) {
        if (k instanceof RSAPublicKey r) {
            return (r.getModulus().bitLength() + 7) / 8;
        }
        if (k instanceof ECPublicKey e) {
            return 1 + 2 * ((e.getParams().getCurve().getField().getFieldSize() + 7) / 8);
        }
        return 32; // Ed25519
    }

    private static String classicalJwk(String alg, PublicKey k) {
        if (k instanceof RSAPublicKey r) {
            byte[] n = r.getModulus().toByteArray();
            if (n[0] == 0) {
                n = Arrays.copyOfRange(n, 1, n.length);
            }
            return "{\"kid\":\"" + KID + "\",\"kty\":\"RSA\",\"alg\":\"" + alg + "\",\"use\":\"sig\",\"n\":\""
                    + B64.encodeToString(n) + "\",\"e\":\"AQAB\"}";
        }
        if (k instanceof ECPublicKey e) {
            int len = (e.getParams().getCurve().getField().getFieldSize() + 7) / 8;
            String crv = len == 32 ? "P-256" : "P-384";
            return "{\"kid\":\"" + KID + "\",\"kty\":\"EC\",\"alg\":\"" + alg + "\",\"use\":\"sig\",\"crv\":\"" + crv
                    + "\",\"x\":\"" + B64.encodeToString(new byte[len]) + "\",\"y\":\"" + B64.encodeToString(new byte[len]) + "\"}";
        }
        return "{\"kid\":\"" + KID + "\",\"kty\":\"OKP\",\"alg\":\"" + alg + "\",\"use\":\"sig\",\"crv\":\"Ed25519\",\"x\":\""
                + B64.encodeToString(new byte[32]) + "\"}";
    }

    SignatureRow postQuantum(PqAlgorithm alg) throws Exception {
        Timing keygen = measure(() -> PqKeyMaterial.keyPair(alg, PqKeyMaterial.generate(alg, random)));
        KeyPair kp = PqKeyMaterial.keyPair(alg, PqKeyMaterial.generate(alg, random));
        PrivateKey priv = kp.getPrivate();
        PublicKey pub = kp.getPublic();
        byte[] input = signingInput(alg.jose());
        Timing sign = measure(() -> PqSignatures.sign(alg, priv, input));
        byte[] sig = PqSignatures.sign(alg, priv, input);
        Timing verify = measure(() -> PqSignatures.verify(alg, pub, input, sig));
        if (!PqSignatures.verify(alg, pub, input, sig)) {
            throw new IllegalStateException(alg + " signature does not verify");
        }
        byte[] raw = PqKeys.rawPublicKey(pub);
        String jwk = "{\"kid\":\"" + KID + "\",\"kty\":\"AKP\",\"alg\":\"" + alg.jose() + "\",\"use\":\"sig\",\"pub\":\""
                + B64.encodeToString(raw) + "\"}";
        return new SignatureRow(alg.jose(), raw.length, sig.length, keygen, sign, verify, jwsCompact(alg.jose(), sig).length(),
                jwk.length());
    }

    KemRow kem(HpkeAlgorithm alg, String idToken) throws Exception {
        HpkeKem kem = alg.kem();
        Timing keygen = measure(() -> {
            byte[] seed = new byte[kem.privateKeyLength()];
            random.nextBytes(seed);
            return kem.publicKey(seed);
        });
        HpkeKeys.HpkePrivateKey priv = HpkeKeys.generate(alg, random);
        byte[] pub = priv.publicKey().getEncoded();
        Timing encaps = measure(() -> kem.encapsulate(pub, random).sharedSecret());
        HpkeKem.Encapsulation e = kem.encapsulate(pub, random);
        Timing decaps = measure(() -> kem.decapsulate(e.encapsulation(), priv.seed()));
        if (!Arrays.equals(kem.decapsulate(e.encapsulation(), priv.seed()), e.sharedSecret())) {
            throw new IllegalStateException(alg + " decapsulation mismatch");
        }
        String jwe = HpkeJwe.encrypt(idToken.getBytes(StandardCharsets.US_ASCII), priv.publicKey(), KID, "A256GCM", random);
        if (!Arrays.equals(HpkeJwe.decrypt(jwe, priv).plaintext(), idToken.getBytes(StandardCharsets.US_ASCII))) {
            throw new IllegalStateException(alg + " JWE round trip failed");
        }
        return new KemRow(alg.jose(), pub.length, kem.encapsulationLength(), keygen, encaps, decaps, jwe.length());
    }

    public Report run() throws Exception {
        List<SignatureRow> signatures = new ArrayList<>();
        for (Classical c : CLASSICAL) {
            signatures.add(classical(c));
        }
        for (PqAlgorithm alg : PqAlgorithm.values()) {
            signatures.add(postQuantum(alg));
        }
        // the nested JWE carries an ID token signed with the project default
        PqAlgorithm def = PqAlgorithm.ML_DSA_87_ES384;
        KeyPair kp = PqKeyMaterial.keyPair(def, PqKeyMaterial.generate(def, random));
        String idToken = jwsCompact(def.jose(), PqSignatures.sign(def, kp.getPrivate(), signingInput(def.jose())));
        List<KemRow> kems = new ArrayList<>();
        for (HpkeAlgorithm alg : HpkeAlgorithm.keyEncryptionAlgorithms()) {
            kems.add(kem(alg, idToken));
        }
        return new Report(signatures, kems);
    }

    private static String us(Timing t) {
        double m = t.medianUs();
        return m >= 10_000 ? String.format(Locale.ROOT, "%.1f ms", m / 1000) : String.format(Locale.ROOT, "%.0f µs", m);
    }

    private static String usP95(Timing t) {
        return us(t) + " (" + us(new Timing(t.p95Us(), 0, 0)) + ")";
    }

    public static String markdown(Report r, long budgetMillis) throws Exception {
        StringBuilder sb = new StringBuilder();
        sb.append("<!-- generated by pqc-bench (make bench) -->\n");
        sb.append("- Date : ").append(LocalDate.now()).append('\n');
        sb.append("- JVM : ").append(System.getProperty("java.vm.name")).append(' ').append(System.getProperty("java.runtime.version"))
                .append(", ").append(System.getProperty("os.name")).append(' ').append(System.getProperty("os.arch"))
                .append(", ").append(Runtime.getRuntime().availableProcessors()).append(" processeurs visibles\n");
        sb.append("- Providers : ML-DSA ").append(JcaProviders.preferred("Signature", "ML-DSA-87").getName())
                .append(", SLH-DSA ").append(JcaProviders.preferred("Signature", "SLH-DSA-SHA2-128S").getName())
                .append(", ML-KEM ").append(JcaProviders.preferred("KEM", "ML-KEM-1024").getName()).append('\n');
        sb.append("- Budget par opération : ").append(budgetMillis).append(" ms (moitié en chauffe), médiane (p95)\n");
        sb.append("- JWS : access token type de ").append(ACCESS_TOKEN_CLAIMS.length()).append(" octets de claims ; JWK : clé publique seule\n\n");
        sb.append("### Signatures\n\n");
        sb.append("| Algorithme | Clé publique (o) | Signature (o) | Génération | Signature | Vérification | JWS (car.) | JWK (car.) |\n");
        sb.append("|---|--:|--:|--:|--:|--:|--:|--:|\n");
        for (SignatureRow s : r.signatures()) {
            sb.append("| `").append(s.alg()).append("` | ").append(s.publicKeyBytes()).append(" | ").append(s.signatureBytes())
                    .append(" | ").append(us(s.keygen())).append(" | ").append(usP95(s.sign())).append(" | ").append(usP95(s.verify()))
                    .append(" | ").append(s.jwsChars()).append(" | ").append(s.jwkChars()).append(" |\n");
        }
        sb.append("\n### KEM (JWE HPKE, mode KE)\n\n");
        sb.append("| Algorithme | Clé publique (o) | Encapsulation (o) | Génération | Encapsulation | Décapsulation | ID token chiffré (car.) |\n");
        sb.append("|---|--:|--:|--:|--:|--:|--:|\n");
        for (KemRow k : r.kems()) {
            sb.append("| `").append(k.alg()).append("` | ").append(k.publicKeyBytes()).append(" | ").append(k.encapsulationBytes())
                    .append(" | ").append(us(k.keygen())).append(" | ").append(usP95(k.encapsulate())).append(" | ")
                    .append(usP95(k.decapsulate())).append(" | ").append(k.jweChars()).append(" |\n");
        }
        sb.append("\nL'ID token chiffré est signé en `ML-DSA-87-ES384` puis chiffré en `A256GCM` (JWE imbriqué).\n");
        return sb.toString();
    }

    public static void main(String[] args) throws Exception {
        long budget = Long.getLong("bench.budgetMs", 1500);
        Report r = new Bench(budget, 5).run();
        String md = markdown(r, budget);
        System.out.println(md);
        if (args.length > 0) {
            Files.writeString(Path.of(args[0]), md);
        }
    }
}
