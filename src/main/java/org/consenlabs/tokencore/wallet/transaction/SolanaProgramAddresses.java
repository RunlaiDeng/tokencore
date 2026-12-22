package org.consenlabs.tokencore.wallet.transaction;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import org.bouncycastle.math.ec.rfc7748.X25519Field;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

/** Solana PDA conventions for public addresses. Not a signature public-key validator. */
final class SolanaProgramAddresses {
    private static final byte[] PDA_MARKER = "ProgramDerivedAddress".getBytes(StandardCharsets.US_ASCII);

    // RFC 8032 Ed25519 parameter d, encoded little-endian over GF(2^255-19).
    private static final int[] EDWARDS_D = X25519Field.create();
    static {
        X25519Field.decode255(NumericUtil.hexToBytes(
                "a3785913ca4deb75abd841414d0a700098e879777940c78c73fe6f2bee6c0352"), EDWARDS_D);
    }

    private SolanaProgramAddresses() {}

    static byte[] associatedAddress(byte[] owner, byte[] tokenProgram, byte[] mint, byte[] associatedProgram) {
        MessageDigest hash;
        try {
            hash = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 provider unavailable", ex);
        }
        byte[] bump = new byte[1];
        for (int i = 255; i > 0; i--) {
            bump[0] = (byte) i;
            hash.update(owner);
            hash.update(tokenProgram);
            hash.update(mint);
            hash.update(bump);
            hash.update(associatedProgram);
            byte[] address = hash.digest(PDA_MARKER);
            if (!isOnCurve(address)) {
                return address;
            }
        }
        throw new IllegalArgumentException("No Solana associated-address bump is available");
    }

    static boolean isOnCurve(byte[] compressed) {
        if (compressed == null || compressed.length != 32) {
            throw new IllegalArgumentException("Expected a 32-byte Solana address");
        }
        // Solana's Dalek check accepts any decompressible Edwards point, including
        // low-order encodings. Signature key validation would reject some points
        // that the on-chain PDA rule treats as on-curve.
        int[] y = X25519Field.create();
        int[] ySquaredMinusOne = X25519Field.create();
        int[] dYSquaredPlusOne = X25519Field.create();
        X25519Field.decode255(compressed, y);
        X25519Field.sqr(y, ySquaredMinusOne);
        X25519Field.mul(EDWARDS_D, ySquaredMinusOne, dYSquaredPlusOne);
        X25519Field.subOne(ySquaredMinusOne);
        X25519Field.addOne(dYSquaredPlusOne);
        return X25519Field.sqrtRatioVar(ySquaredMinusOne, dYSquaredPlusOne, y);
    }
}
