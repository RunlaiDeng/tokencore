package org.consenlabs.tokencore.wallet.address;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Pattern;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

/** EIP-55 public address formatting, without network, ownership or payment policy checks. */
public final class EvmAddress {
    private static final Pattern ADDRESS = Pattern.compile("0x[0-9a-fA-F]{40}");

    private EvmAddress() {}

    /**
     * Accepts 20 bytes of 0x-prefixed ASCII hex. Uniform case is treated as unchecked;
     * mixed case must already be a valid EIP-55 spelling. Zero is a valid encoding.
     */
    public static String toChecksum(String address) {
        if (address == null || !ADDRESS.matcher(address).matches()) {
            throw new IllegalArgumentException("Expected a 20-byte 0x-prefixed EVM address");
        }
        String body = address.substring(2);
        String lower = body.toLowerCase(Locale.ROOT);
        String hash = NumericUtil.bytesToHex(Hash.keccak256(lower.getBytes(StandardCharsets.US_ASCII)));
        StringBuilder checked = new StringBuilder(42).append("0x");
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            checked.append(Character.digit(hash.charAt(i), 16) >= 8 ? Character.toUpperCase(c) : c);
        }
        String result = checked.toString();
        if (!body.equals(lower) && !body.equals(body.toUpperCase(Locale.ROOT)) && !address.equals(result)) {
            throw new IllegalArgumentException("Wrong EIP-55 checksum");
        }
        return result;
    }
}
