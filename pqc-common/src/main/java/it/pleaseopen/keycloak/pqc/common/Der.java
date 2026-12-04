package it.pleaseopen.keycloak.pqc.common;

import java.io.ByteArrayOutputStream;
import java.io.IOException;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;

/**
 * Minimal DER encoder for the fixed structures this project emits (SPKI and PKCS#8 wrappers around raw keys).
 * Parsing is always delegated to BouncyCastle's ASN.1 classes.
 */
final class Der {

    private Der() {
    }

    static byte[] tlv(int tag, byte[]... content) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        for (byte[] c : content) {
            body.writeBytes(c);
        }
        byte[] b = body.toByteArray();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        writeLength(out, b.length);
        out.writeBytes(b);
        return out.toByteArray();
    }

    static byte[] sequence(byte[]... content) {
        return tlv(0x30, content);
    }

    static byte[] octetString(byte[] content) {
        return tlv(0x04, content);
    }

    static byte[] bitString(byte[] content) {
        byte[] withUnusedBits = new byte[content.length + 1];
        System.arraycopy(content, 0, withUnusedBits, 1, content.length);
        return tlv(0x03, withUnusedBits);
    }

    static byte[] oid(String oid) {
        try {
            return new ASN1ObjectIdentifier(oid).getEncoded();
        } catch (IOException e) {
            throw new IllegalArgumentException(e);
        }
    }

    static byte[] integerZero() {
        return new byte[] { 0x02, 0x01, 0x00 };
    }

    /** AlgorithmIdentifier with absent parameters (RFC 9881, RFC 9909). */
    static byte[] algorithmIdentifier(String oid) {
        return sequence(oid(oid));
    }

    static byte[] subjectPublicKeyInfo(String oid, byte[] rawPublicKey) {
        return sequence(algorithmIdentifier(oid), bitString(rawPublicKey));
    }

    /** OneAsymmetricKey v1 whose privateKey OCTET STRING wraps {@code privateKeyContent}. */
    static byte[] privateKeyInfo(String oid, byte[] privateKeyContent) {
        return sequence(integerZero(), algorithmIdentifier(oid), octetString(privateKeyContent));
    }

    private static void writeLength(ByteArrayOutputStream out, int len) {
        if (len < 0x80) {
            out.write(len);
        } else if (len < 0x100) {
            out.write(0x81);
            out.write(len);
        } else if (len < 0x10000) {
            out.write(0x82);
            out.write(len >> 8);
            out.write(len);
        } else {
            out.write(0x83);
            out.write(len >> 16);
            out.write(len >> 8);
            out.write(len);
        }
    }
}
