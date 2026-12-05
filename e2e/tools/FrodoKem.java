// FrodoKEM operations for the e2e tests (Node has no FrodoKEM implementation). Only the KEM runs here, on
// BouncyCastle; the HPKE key schedule, AEAD and JWE layers stay in lib/hpke.js. The seed -> key pair expansion is
// written again from the specification of ADR 0012 (not shared with the Keycloak providers), so that the e2e tests
// also check it.
//
// Usage (hex values on stdin, one per line, results on stdout, one per line):
//   java -cp bcprov.jar FrodoKem.java pub <variant>      stdin: seed        stdout: public key
//   java -cp bcprov.jar FrodoKem.java encap <variant>    stdin: public key  stdout: encapsulation, shared secret
//   java -cp bcprov.jar FrodoKem.java decap <variant>    stdin: seed, enc   stdout: shared secret
// variant: 976-AES, 976-SHAKE, 1344-AES, 1344-SHAKE
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.HexFormat;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.generators.FrodoKEMKeyPairGenerator;
import org.bouncycastle.crypto.kems.FrodoKEMExtractor;
import org.bouncycastle.crypto.kems.FrodoKEMGenerator;
import org.bouncycastle.crypto.params.FrodoKEMKeyGenerationParameters;
import org.bouncycastle.crypto.params.FrodoKEMParameters;
import org.bouncycastle.crypto.params.FrodoKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.FrodoKEMPublicKeyParameters;

public class FrodoKem {

    static FrodoKEMParameters params(String v) {
        return switch (v) {
            case "976-AES" -> FrodoKEMParameters.frodokem976aes;
            case "976-SHAKE" -> FrodoKEMParameters.frodokem976shake;
            case "1344-AES" -> FrodoKEMParameters.frodokem1344aes;
            case "1344-SHAKE" -> FrodoKEMParameters.frodokem1344shake;
            default -> throw new IllegalArgumentException(v);
        };
    }

    /** Key generation randomness = SHAKE256("FrodoKEM-HPKE-KeyGen" || seed). */
    static AsymmetricCipherKeyPair keyPair(FrodoKEMParameters p, byte[] seed) {
        SHAKEDigest shake = new SHAKEDigest(256);
        byte[] label = "FrodoKEM-HPKE-KeyGen".getBytes(StandardCharsets.US_ASCII);
        shake.update(label, 0, label.length);
        shake.update(seed, 0, seed.length);
        SecureRandom stream = new SecureRandom() {
            @Override
            public void nextBytes(byte[] b) {
                shake.doOutput(b, 0, b.length);
            }
        };
        FrodoKEMKeyPairGenerator g = new FrodoKEMKeyPairGenerator();
        g.init(new FrodoKEMKeyGenerationParameters(stream, p));
        return g.generateKeyPair();
    }

    public static void main(String[] args) throws Exception {
        HexFormat hex = HexFormat.of();
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        FrodoKEMParameters p = params(args[1]);
        switch (args[0]) {
            case "pub" -> System.out.println(hex.formatHex(((FrodoKEMPublicKeyParameters) keyPair(p, hex.parseHex(in.readLine().trim())).getPublic()).getEncoded()));
            case "encap" -> {
                SecretWithEncapsulation s = new FrodoKEMGenerator(new SecureRandom())
                        .generateEncapsulated(new FrodoKEMPublicKeyParameters(p, hex.parseHex(in.readLine().trim())));
                System.out.println(hex.formatHex(s.getEncapsulation()));
                System.out.println(hex.formatHex(s.getSecret()));
            }
            case "decap" -> {
                byte[] seed = hex.parseHex(in.readLine().trim());
                byte[] enc = hex.parseHex(in.readLine().trim());
                FrodoKEMPrivateKeyParameters sk = (FrodoKEMPrivateKeyParameters) keyPair(p, seed).getPrivate();
                System.out.println(hex.formatHex(new FrodoKEMExtractor(sk).extractSecret(enc)));
            }
            default -> throw new IllegalArgumentException(args[0]);
        }
    }
}
