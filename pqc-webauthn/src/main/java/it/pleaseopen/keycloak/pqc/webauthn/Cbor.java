package it.pleaseopen.keycloak.pqc.webauthn;

import it.pleaseopen.keycloak.pqc.webauthn.PqcWebAuthn.VerificationException;

/**
 * Measures the encoded length of one CBOR data item (RFC 8949), which Jackson does not expose. Authenticator data
 * embeds the credential public key (and extensions) without a length prefix, so the parser needs to know where the
 * item ends. Only definite lengths are accepted: CTAP2 canonical CBOR never uses indefinite lengths, and refusing them
 * keeps this scanner trivial. Nesting is bounded.
 */
final class Cbor {

    private static final int MAX_DEPTH = 16;

    private Cbor() {
    }

    static int itemLength(byte[] data, int offset) throws VerificationException {
        return skip(data, offset, 0) - offset;
    }

    private static int skip(byte[] data, int off, int depth) throws VerificationException {
        if (depth > MAX_DEPTH) {
            throw new VerificationException("malformed_cbor", "nesting deeper than " + MAX_DEPTH);
        }
        need(data, off, 1);
        int initial = data[off] & 0xff;
        int major = initial >>> 5;
        int info = initial & 0x1f;
        off++;
        long arg;
        if (info < 24) {
            arg = info;
        } else if (info <= 27) {
            int n = 1 << (info - 24);
            need(data, off, n);
            arg = 0;
            for (int i = 0; i < n; i++) {
                arg = (arg << 8) | (data[off + i] & 0xff);
            }
            off += n;
            if (arg < 0) {
                throw new VerificationException("malformed_cbor", "argument out of range");
            }
        } else {
            throw new VerificationException("malformed_cbor", "indefinite length or reserved additional information");
        }
        switch (major) {
            case 0, 1 -> {
                return off;
            }
            case 2, 3 -> {
                if (arg > data.length - off) {
                    throw new VerificationException("malformed_cbor", "truncated string");
                }
                return off + (int) arg;
            }
            case 4, 5 -> {
                long items = major == 5 ? arg * 2 : arg;
                if (items > data.length - off) {
                    throw new VerificationException("malformed_cbor", "truncated container");
                }
                for (long i = 0; i < items; i++) {
                    off = skip(data, off, depth + 1);
                }
                return off;
            }
            case 6 -> {
                return skip(data, off, depth + 1);
            }
            default -> {
                // major 7: simple values and floats; the argument bytes were already consumed
                return off;
            }
        }
    }

    private static void need(byte[] data, int off, int n) throws VerificationException {
        if (off < 0 || n > data.length - off) {
            throw new VerificationException("malformed_cbor", "truncated item");
        }
    }
}
