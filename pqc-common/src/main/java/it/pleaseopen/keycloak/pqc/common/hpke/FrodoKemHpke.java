package it.pleaseopen.keycloak.pqc.common.hpke;

import java.security.SecureRandom;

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

/**
 * FrodoKEM (salted variant of the ISO/IEC 18033-2 amendment draft, as implemented by BouncyCastle) as an HPKE KEM.
 * FrodoKEM rests on plain LWE (unstructured lattices): it is the conservative alternative to ML-KEM recommended by BSI
 * and ANSSI, and is not affected by attacks that exploit the ring/module structure.
 *
 * <p><b>Experimental, not interoperable.</b> No HPKE kem_id nor JOSE identifier is registered for FrodoKEM. The
 * kem_ids below are private values of this project, see ADR 0012.</p>
 *
 * <p>The private key is a 32-byte seed, like the other KEMs of this package. A FrodoKEM private key is 31 to 43 KB,
 * too large for Keycloak's component configuration column (2000 characters). The key pair is regenerated from the
 * seed: BouncyCastle's key generation draws its randomness {@code s || seedSE || z} in a single
 * {@link SecureRandom#nextBytes} call, which is served by {@code SHAKE256(seed)}. This is the FrodoKEM key generation
 * with the randomness derived from a seed, the same approach as the ML-KEM (d||z) and X-Wing seeds; it relies on
 * BouncyCastle keeping that single draw, which the unit tests pin with known answers.</p>
 */
public final class FrodoKemHpke implements HpkeKem {

    /** Private kem_ids (unregistered). */
    public static final int FRODO976_AES_ID = 0xFF00;
    public static final int FRODO976_SHAKE_ID = 0xFF01;
    public static final int FRODO1344_AES_ID = 0xFF02;
    public static final int FRODO1344_SHAKE_ID = 0xFF03;

    public static final FrodoKemHpke FRODO976_AES = new FrodoKemHpke(FRODO976_AES_ID, "FrodoKEM-976-AES",
            FrodoKEMParameters.frodokem976aes, 15632, 15792);
    public static final FrodoKemHpke FRODO976_SHAKE = new FrodoKemHpke(FRODO976_SHAKE_ID, "FrodoKEM-976-SHAKE",
            FrodoKEMParameters.frodokem976shake, 15632, 15792);
    public static final FrodoKemHpke FRODO1344_AES = new FrodoKemHpke(FRODO1344_AES_ID, "FrodoKEM-1344-AES",
            FrodoKEMParameters.frodokem1344aes, 21520, 21696);
    public static final FrodoKemHpke FRODO1344_SHAKE = new FrodoKemHpke(FRODO1344_SHAKE_ID, "FrodoKEM-1344-SHAKE",
            FrodoKEMParameters.frodokem1344shake, 21520, 21696);

    private static final int SEED_LENGTH = 32;

    private final int id;
    private final String name;
    private final FrodoKEMParameters parameters;
    private final int publicKeyLength;
    private final int encapsulationLength;

    private FrodoKemHpke(int id, String name, FrodoKEMParameters parameters, int publicKeyLength, int encapsulationLength) {
        this.id = id;
        this.name = name;
        this.parameters = parameters;
        this.publicKeyLength = publicKeyLength;
        this.encapsulationLength = encapsulationLength;
    }

    @Override
    public int id() {
        return id;
    }

    @Override
    public String name() {
        return name;
    }

    @Override
    public int privateKeyLength() {
        return SEED_LENGTH;
    }

    @Override
    public int publicKeyLength() {
        return publicKeyLength;
    }

    @Override
    public int encapsulationLength() {
        return encapsulationLength;
    }

    @Override
    public byte[] publicKey(byte[] seed) {
        return ((FrodoKEMPublicKeyParameters) keyPair(seed).getPublic()).getEncoded();
    }

    @Override
    public Encapsulation encapsulate(byte[] publicKey, SecureRandom random) {
        HpkeKem.checkLength(publicKey, publicKeyLength, name + " public key");
        SecretWithEncapsulation s = new FrodoKEMGenerator(random)
                .generateEncapsulated(new FrodoKEMPublicKeyParameters(parameters, publicKey.clone()));
        return new Encapsulation(s.getEncapsulation(), s.getSecret());
    }

    @Override
    public byte[] decapsulate(byte[] encapsulation, byte[] seed) {
        HpkeKem.checkLength(encapsulation, encapsulationLength, name + " encapsulation");
        FrodoKEMPrivateKeyParameters sk = (FrodoKEMPrivateKeyParameters) keyPair(seed).getPrivate();
        try {
            return new FrodoKEMExtractor(sk).extractSecret(encapsulation);
        } finally {
            sk.destroy();
        }
    }

    private AsymmetricCipherKeyPair keyPair(byte[] seed) {
        HpkeKem.checkLength(seed, SEED_LENGTH, name + " seed");
        FrodoKEMKeyPairGenerator generator = new FrodoKEMKeyPairGenerator();
        generator.init(new FrodoKEMKeyGenerationParameters(new SeedExpander(seed), parameters));
        return generator.generateKeyPair();
    }

    /** SecureRandom serving SHAKE256(seed): deterministic, only used for key generation from a seed. */
    private static final class SeedExpander extends SecureRandom {
        private static final long serialVersionUID = 1L;
        private final transient SHAKEDigest shake = new SHAKEDigest(256);

        SeedExpander(byte[] seed) {
            super(null, null);
            byte[] label = "FrodoKEM-HPKE-KeyGen".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            shake.update(label, 0, label.length);
            shake.update(seed, 0, seed.length);
        }

        @Override
        public synchronized void nextBytes(byte[] bytes) {
            // doOutput keeps the XOF state, so successive calls continue the same stream
            shake.doOutput(bytes, 0, bytes.length);
        }

        @Override
        public void setSeed(long seed) {
            // ignored: the constructor of SecureRandom calls it, and the stream is fixed by the seed
        }

        @Override
        public byte[] generateSeed(int numBytes) {
            throw new UnsupportedOperationException("deterministic expander");
        }

        @Override
        public void setSeed(byte[] seed) {
            throw new UnsupportedOperationException("deterministic expander");
        }
    }
}
