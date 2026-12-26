package org.consenlabs.tokencore.wallet.address;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import org.bitcoinj.core.Base58;
import org.consenlabs.tokencore.foundation.crypto.Hash;

/**
 * Offline public SS58 text encoding for a 32-byte account identifier.
 * The caller explicitly chooses the numeric format prefix. A successful
 * decode does not identify the chain or prove that the account exists.
 */
public final class Ss58AccountId32 {
    private static final byte[] CHECKSUM_DOMAIN = "SS58PRE".getBytes(StandardCharsets.US_ASCII);
    private static final int ACCOUNT_ID_LENGTH = 32;
    private static final int CHECKSUM_LENGTH = 2;

    private Ss58AccountId32() {}

    /**
     * Formats a 32-byte account identifier for the supplied prefix.
     * @param prefix format number 0 through 16383, excluding reserved 46 and 47
     * @param accountId exactly 32 public account identifier bytes
     * @return canonical SS58 address
     * @throws IllegalArgumentException if the prefix or identifier is invalid
     */
    public static String encode(int prefix, byte[] accountId) {
        byte[] prefixBytes = prefixBytes(prefix);
        if (accountId == null || accountId.length != ACCOUNT_ID_LENGTH) {
            throw new IllegalArgumentException("Expected a 32-byte account identifier");
        }
        int end = prefixBytes.length + ACCOUNT_ID_LENGTH;
        byte[] raw = Arrays.copyOf(prefixBytes, end + CHECKSUM_LENGTH);
        System.arraycopy(accountId, 0, raw, prefixBytes.length, ACCOUNT_ID_LENGTH);
        System.arraycopy(checksum(raw, end), 0, raw, end, CHECKSUM_LENGTH);
        return Base58.encode(raw);
    }

    /**
     * Parses a canonical SS58 AccountId32 address for an explicitly selected prefix.
     * @param expectedPrefix format number 0 through 16383, excluding reserved 46 and 47
     * @param address canonical, case-sensitive encoded address
     * @return a new array containing the 32 public identifier bytes
     * @throws IllegalArgumentException if the address or expected prefix is invalid
     */
    public static byte[] decode(int expectedPrefix, String address) {
        byte[] prefixBytes = prefixBytes(expectedPrefix);
        // A canonical 35- or 36-byte address is no longer than 49 Base58 characters.
        int end = prefixBytes.length + ACCOUNT_ID_LENGTH;
        if (address == null || address.length() < end + CHECKSUM_LENGTH || address.length() > 49) {
            throw new IllegalArgumentException("Expected an SS58 AccountId32 address");
        }
        byte[] raw = Base58.decode(address);
        if (raw.length != end + CHECKSUM_LENGTH) {
            throw new IllegalArgumentException("Invalid SS58 AccountId32 length");
        }
        // Checking the exact prefix bytes also excludes overlong encodings of small prefixes.
        for (int i = 0; i < prefixBytes.length; i++) {
            if (raw[i] != prefixBytes[i]) {
                throw new IllegalArgumentException("Unexpected SS58 format prefix");
            }
        }
        if (!MessageDigest.isEqual(checksum(raw, end), Arrays.copyOfRange(raw, end, raw.length))
                || !Base58.encode(raw).equals(address)) {
            throw new IllegalArgumentException("Invalid SS58 address or checksum");
        }
        return Arrays.copyOfRange(raw, prefixBytes.length, end);
    }

    private static byte[] prefixBytes(int prefix) {
        if (prefix < 0 || prefix > 16383 || prefix == 46 || prefix == 47) {
            throw new IllegalArgumentException("Invalid or reserved SS58 format prefix");
        }
        if (prefix < 64) {
            return new byte[] {(byte) prefix};
        }
        return new byte[] {(byte) (0x40 | ((prefix & 0xfc) >>> 2)),
                (byte) ((prefix >>> 8) | ((prefix & 0x03) << 6))};
    }

    private static byte[] checksum(byte[] raw, int end) {
        byte[] input = Arrays.copyOf(CHECKSUM_DOMAIN, CHECKSUM_DOMAIN.length + end);
        System.arraycopy(raw, 0, input, CHECKSUM_DOMAIN.length, end);
        return Arrays.copyOf(Hash.blake2b(input, 512), CHECKSUM_LENGTH);
    }
}
