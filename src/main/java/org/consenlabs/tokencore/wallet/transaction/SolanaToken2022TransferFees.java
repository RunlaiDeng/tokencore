package org.consenlabs.tokencore.wallet.transaction;

import java.math.BigInteger;

/** Bounded Token-2022 extension decoding for a single fee-bearing mint profile. */
final class SolanaToken2022TransferFees {
    static final int MINT_ACCOUNT_SIZE = 278;
    private static final int TOKEN_ACCOUNT_SIZE = 182;
    private static final int EXTENSION_START = 166;
    private static final int TRANSFER_FEE_CONFIG = 1;
    private static final int TRANSFER_FEE_AMOUNT = 2;
    private static final int IMMUTABLE_OWNER = 7;
    private static final int BASIS_POINTS = 10_000;
    private static final BigInteger BASIS_POINTS_N = BigInteger.valueOf(BASIS_POINTS);

    private SolanaToken2022TransferFees() {}

    static Schedule schedule(byte[] mint, BigInteger epoch) {
        requireU64(epoch, "observed Solana epoch");
        if (mint.length != MINT_ACCOUNT_SIZE || mint[165] != 1
                || u16(mint, EXTENSION_START) != TRANSFER_FEE_CONFIG || u16(mint, 168) != 108) {
            throw new IllegalArgumentException("Expected exactly one Token-2022 TransferFeeConfig mint extension");
        }
        for (int i = 82; i < 165; i++) {
            if (mint[i] != 0) throw new IllegalArgumentException("Invalid Token-2022 mint padding");
        }
        // 64 authority bytes + 8 withheld-amount bytes precede the two fixed-width records.
        Schedule older = new Schedule(mint, 242);
        Schedule newer = new Schedule(mint, 260);
        if (older.epoch.compareTo(newer.epoch) > 0 || epoch.compareTo(older.epoch) < 0) {
            throw new IllegalArgumentException("Invalid Token-2022 fee schedule or stale epoch");
        }
        return epoch.compareTo(newer.epoch) < 0 ? older : newer;
    }

    static boolean isSupportedAta(byte[] account) {
        if (account.length != TOKEN_ACCOUNT_SIZE || account[165] != 2) return false;
        boolean immutableOwner = false;
        boolean transferFeeAmount = false;
        for (int offset = EXTENSION_START; offset < account.length;) {
            if (account.length - offset < 4) return false;
            int type = u16(account, offset), size = u16(account, offset + 2);
            offset += 4;
            if (size > account.length - offset) return false;
            if (type == IMMUTABLE_OWNER && size == 0 && !immutableOwner) {
                immutableOwner = true;
            } else if (type == TRANSFER_FEE_AMOUNT && size == 8 && !transferFeeAmount) {
                transferFeeAmount = true;
            } else {
                return false;
            }
            offset += size;
        }
        return immutableOwner && transferFeeAmount;
    }

    static BigInteger readU64(byte[] data, int offset) {
        byte[] bytes = new byte[Long.BYTES];
        for (int i = 0; i < bytes.length; i++) bytes[bytes.length - 1 - i] = data[offset + i];
        return new BigInteger(1, bytes);
    }

    static void requireU64(BigInteger value, String field) {
        if (value == null || value.signum() < 0 || value.bitLength() > 64) {
            throw new IllegalArgumentException("Invalid " + field);
        }
    }

    private static int u16(byte[] data, int offset) {
        return Byte.toUnsignedInt(data[offset]) | (Byte.toUnsignedInt(data[offset + 1]) << 8);
    }

    static final class Schedule {
        final BigInteger epoch;
        final BigInteger cap;
        final int bps;

        private Schedule(byte[] data, int offset) {
            epoch = readU64(data, offset);
            cap = readU64(data, offset + 8);
            bps = u16(data, offset + 16);
            if (bps > BASIS_POINTS) throw new IllegalArgumentException("Invalid Token-2022 transfer fee basis points");
        }

        BigInteger apply(BigInteger gross) {
            // Exact integer ceiling and cap; BigInteger prevents u64 intermediate overflow.
            return gross.multiply(BigInteger.valueOf(bps)).add(BASIS_POINTS_N.subtract(BigInteger.ONE))
                    .divide(BASIS_POINTS_N).min(cap);
        }
    }
}
