package it.pleaseopen.keycloak.pqc.common.hpke;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.security.auth.Destroyable;

/**
 * HPKE key objects for Keycloak's key manager and JWE code, which only handle {@link java.security.Key}. There is no
 * JCA KeyFactory for these KEMs (the JDK has ML-KEM but no hybrids, and no HPKE-pq serialization): the keys simply
 * carry the raw HPKE serialization, tagged with their JOSE algorithm, as {@link #getAlgorithm()}.
 */
public final class HpkeKeys {

    private HpkeKeys() {
    }

    public static final class HpkePublicKey implements PublicKey {
        private static final long serialVersionUID = 1L;
        private final HpkeAlgorithm algorithm;
        private final byte[] encoded;

        public HpkePublicKey(HpkeAlgorithm algorithm, byte[] encoded) {
            HpkeKem.checkLength(encoded, algorithm.kem().publicKeyLength(), algorithm.jose() + " public key");
            this.algorithm = algorithm;
            this.encoded = encoded.clone();
        }

        public HpkeAlgorithm hpkeAlgorithm() {
            return algorithm;
        }

        /** The JOSE algorithm: Keycloak treats "HPKE-*" key algorithms as AKP keys (patch 0002). */
        @Override
        public String getAlgorithm() {
            return algorithm.jose();
        }

        @Override
        public String getFormat() {
            return "RAW";
        }

        @Override
        public byte[] getEncoded() {
            return encoded.clone();
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof HpkePublicKey k && k.algorithm == algorithm && Arrays.equals(k.encoded, encoded);
        }

        @Override
        public int hashCode() {
            return 31 * algorithm.hashCode() + Arrays.hashCode(encoded);
        }
    }

    public static final class HpkePrivateKey implements PrivateKey, Destroyable {
        private static final long serialVersionUID = 1L;
        private final HpkeAlgorithm algorithm;
        private final byte[] seed;
        private volatile boolean destroyed;

        public HpkePrivateKey(HpkeAlgorithm algorithm, byte[] seed) {
            HpkeKem.checkLength(seed, algorithm.kem().privateKeyLength(), algorithm.jose() + " private key");
            this.algorithm = algorithm;
            this.seed = seed.clone();
        }

        public HpkeAlgorithm hpkeAlgorithm() {
            return algorithm;
        }

        /** Copy of the seed (JWK "priv"). */
        public byte[] seed() {
            if (destroyed) {
                throw new IllegalStateException("key destroyed");
            }
            return seed.clone();
        }

        public HpkePublicKey publicKey() {
            return new HpkePublicKey(algorithm, algorithm.kem().publicKey(seed()));
        }

        @Override
        public String getAlgorithm() {
            return algorithm.jose();
        }

        /** Private key material is never handed out through the generic {@link java.security.Key} API. */
        @Override
        public String getFormat() {
            return null;
        }

        @Override
        public byte[] getEncoded() {
            return null;
        }

        @Override
        public void destroy() {
            Arrays.fill(seed, (byte) 0);
            destroyed = true;
        }

        @Override
        public boolean isDestroyed() {
            return destroyed;
        }
    }

    public static HpkePrivateKey generate(HpkeAlgorithm algorithm, SecureRandom random) {
        byte[] seed = new byte[algorithm.kem().privateKeyLength()];
        random.nextBytes(seed);
        try {
            return new HpkePrivateKey(algorithm, seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }
}
