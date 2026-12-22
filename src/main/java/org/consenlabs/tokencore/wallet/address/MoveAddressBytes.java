package org.consenlabs.tokencore.wallet.address;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.util.Locale;

/** Fixed 32-byte address representation used by the two Move chains' separate protocols. */
public final class MoveAddressBytes {
    private MoveAddressBytes() {}

    public static byte[] parse(String address) {
        String hex = address == null ? "" : address.replaceFirst("^(0x|0X)", "");
        if (!hex.matches("[0-9A-Fa-f]{1,64}")) {
            throw new IllegalArgumentException("Expected a Move address with at most 32 hexadecimal bytes");
        }
        String padded = String.format(Locale.ROOT, "%64s", hex).replace(' ', '0');
        return NumericUtil.hexToBytes(padded);
    }

    public static String format(byte[] address) {
        if (address == null || address.length != 32) {
            throw new IllegalArgumentException("Expected a 32-byte Move address");
        }
        return "0x" + NumericUtil.bytesToHex(address);
    }
}
