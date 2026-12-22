package com.dropsync.app;

import org.bouncycastle.math.ec.rfc7748.X25519;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pairing v2, byte-compatible with src/pairing.js: CPace (draft-irtf-cfrg-cpace, X25519 + SHA-512).
 * The code never leaves the device and an observer or impostor cannot test guesses offline.
 */
final class PairingExchange {
    static final int VERSION = 2;
    static final String LABEL = "DropSync pairing v2";
    private static final byte[] DSI = utf8("CPace255");
    private static final BigInteger P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger J = BigInteger.valueOf(486662);

    static final class Keys {
        final byte[] confirmation, session, initiatorKey, responderKey;
        Keys(byte[] confirmation, byte[] session, byte[] initiatorKey, byte[] responderKey) {
            this.confirmation = confirmation; this.session = session; this.initiatorKey = initiatorKey; this.responderKey = responderKey;
        }
    }

    final byte[] share;
    private final boolean initiator;
    private final byte[] sessionId, initiatorIdentity, scalar;

    /** Identities come from {@link #identity}; scalar is 32 fresh random bytes. */
    PairingExchange(boolean initiator, String code, String requestId, byte[] initiatorIdentity, byte[] responderIdentity, byte[] scalar) throws IOException, GeneralSecurityException {
        this.initiator = initiator;
        this.sessionId = utf8(requestId);
        this.initiatorIdentity = initiatorIdentity;
        this.scalar = scalar.clone();
        this.share = multiply(this.scalar, generator(utf8(code), lengthValue(utf8(LABEL), responderIdentity), sessionId));
    }

    static byte[] identity(String deviceId, String signingPublicKey, String exchangePublicKey) {
        return lengthValue(utf8(deviceId), utf8(signingPublicKey), utf8(exchangePublicKey));
    }

    Keys finish(byte[] peerShare) throws IOException, GeneralSecurityException {
        byte[] shared = multiply(scalar, peerShare);
        byte[] secret = intermediateKey(sessionId, shared, initiator ? share : peerShare, initiatorIdentity, initiator ? peerShare : share, new byte[0]);
        return new Keys(derive(secret, "responder confirmation"), derive(secret, "session"), derive(secret, "initiator"), derive(secret, "responder"));
    }

    static byte[] intermediateKey(byte[] sessionId, byte[] shared, byte[] firstShare, byte[] firstData, byte[] secondShare, byte[] secondData) throws GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SHA-512");
        digest.update(lengthValue(utf8("CPace255_ISK"), sessionId, shared));
        digest.update(lengthValue(firstShare, firstData));
        return digest.digest(lengthValue(secondShare, secondData));
    }

    static byte[] generator(byte[] secret, byte[] context, byte[] sessionId) throws GeneralSecurityException {
        byte[] padding = new byte[Math.max(0, 128 - 1 - lengthValue(secret).length - lengthValue(DSI).length)];
        byte[] hash = MessageDigest.getInstance("SHA-512").digest(lengthValue(DSI, secret, padding, context, sessionId));
        return encodeLittleEndian(mapToCurve(decodeLittleEndian(Arrays.copyOf(hash, 32))));
    }

    static byte[] multiply(byte[] scalar, byte[] point) throws IOException {
        if (point.length != 32) throw new IOException("Invalid pairing key share");
        byte[] result = new byte[32];
        // False for low-order points, whose result would not depend on the secret.
        if (!X25519.calculateAgreement(scalar, 0, point, 0, result, 0)) throw new IOException("Invalid pairing key share");
        return result;
    }

    /** Elligator 2 for Curve25519. */
    private static BigInteger mapToCurve(BigInteger r) {
        BigInteger v = J.negate().multiply(BigInteger.ONE.add(r.multiply(r).shiftLeft(1)).modInverse(P)).mod(P);
        BigInteger curve = v.multiply(v.multiply(v).add(J.multiply(v)).add(BigInteger.ONE)).mod(P);
        boolean square = !curve.modPow(P.subtract(BigInteger.ONE).shiftRight(1), P).equals(P.subtract(BigInteger.ONE));
        return square ? v : v.negate().subtract(J).mod(P);
    }

    private static BigInteger decodeLittleEndian(byte[] bytes) {
        byte[] value = reverse(bytes); value[0] &= 0x7f;
        return new BigInteger(1, value).mod(P);
    }

    private static byte[] encodeLittleEndian(BigInteger value) {
        byte[] encoded = value.toByteArray(), result = new byte[32];
        int length = Math.min(32, encoded.length);
        System.arraycopy(encoded, encoded.length - length, result, 32 - length, length);
        return reverse(result);
    }

    private static byte[] reverse(byte[] bytes) {
        byte[] result = new byte[bytes.length];
        for (int index = 0; index < bytes.length; index++) result[index] = bytes[bytes.length - 1 - index];
        return result;
    }

    /** Prefixes every part with its LEB128 length, so parts cannot be shifted into each other. */
    private static byte[] lengthValue(byte[]... parts) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            int length = part.length;
            do { output.write(length < 128 ? length : (length & 0x7f) | 0x80); length >>= 7; } while (length > 0);
            output.write(part, 0, part.length);
        }
        return output.toByteArray();
    }

    /** HKDF-SHA-256 with the request ID as salt; one output block is enough for 32 bytes. */
    private byte[] derive(byte[] secret, String purpose) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(sessionId, "HmacSHA256"));
        byte[] key = mac.doFinal(secret);
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        mac.update(utf8(LABEL + "\0" + purpose));
        return mac.doFinal(new byte[]{1});
    }

    private static byte[] utf8(String value) { return value.getBytes(StandardCharsets.UTF_8); }
}
