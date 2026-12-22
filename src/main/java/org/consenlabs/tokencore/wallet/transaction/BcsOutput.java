package org.consenlabs.tokencore.wallet.transaction;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;

/** Narrow Binary Canonical Serialization writer for the explicitly supported transaction schemas. */
final class BcsOutput {
    private final ByteArrayOutputStream bytes = new ByteArrayOutputStream();

    BcsOutput u8(int value) {
        if (value < 0 || value > 255) {
            throw new IllegalArgumentException("Expected u8");
        }
        bytes.write(value);
        return this;
    }

    BcsOutput u16(int value) {
        if (value < 0 || value > 0xffff) {
            throw new IllegalArgumentException("Expected u16");
        }
        return u8(value & 255).u8(value >>> 8);
    }

    BcsOutput u64(BigInteger value) {
        requireU64("value", value, false);
        for (int i = 0; i < 8; i++) {
            u8(value.shiftRight(i * 8).intValue() & 255);
        }
        return this;
    }

    BcsOutput listLength(int value) {
        if (value < 0) {
            throw new IllegalArgumentException("Expected nonnegative ULEB128");
        }
        while ((value & ~0x7f) != 0) {
            u8((value & 0x7f) | 0x80);
            value >>>= 7;
        }
        return u8(value);
    }

    BcsOutput fixed(byte[] value) {
        bytes.write(value, 0, value.length);
        return this;
    }

    BcsOutput vector(byte[] value) {
        return listLength(value.length).fixed(value);
    }

    BcsOutput identifier(String value) {
        return vector(value.getBytes(StandardCharsets.UTF_8));
    }

    byte[] toByteArray() {
        return bytes.toByteArray();
    }

    static BigInteger requireU64(String name, BigInteger value, boolean positive) {
        if (value == null || value.signum() < (positive ? 1 : 0) || value.bitLength() > 64) {
            throw new IllegalArgumentException("Invalid " + name + " (expected uint64)");
        }
        return value;
    }
}
