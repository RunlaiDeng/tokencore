package org.consenlabs.tokencore.wallet.address;

/**
 * Offline public address formatting for an explicitly chosen XDC context.
 * The {@code xdc} and {@code 0x} prefixes encode the same 20 bytes. Neither establishes
 * the chain, address ownership, checksum validity, or transaction support.
 */
public final class XdcAddress {
    private static final int ADDRESS_BYTES = 20;
    private static final String HEX = "0123456789abcdef";
    private static final String XDC = "xdc";
    private static final String EVM = "0x";

    private XdcAddress() {}

    /** Converts either explicit form to the XDC display form, preserving payload case. */
    public static String toXdc(String address) {
        return XDC + address.substring(requireAddress(address));
    }

    /** Converts either explicit form to the EVM display form, preserving payload case. */
    public static String toEvm(String address) {
        return EVM + address.substring(requireAddress(address));
    }

    /** Decodes either explicit form to 20 bytes, without interpreting checksum case. */
    public static byte[] decode(String address) {
        int start = requireAddress(address);
        byte[] result = new byte[ADDRESS_BYTES];
        for (int i = 0; i < result.length; i++) {
            int offset = start + i * 2;
            result[i] = (byte) ((digit(address.charAt(offset)) << 4) | digit(address.charAt(offset + 1)));
        }
        return result;
    }

    /** Encodes exactly 20 bytes as a lowercase {@code xdc} address, without a checksum. */
    public static String encodeXdc(byte[] address) {
        return encode(XDC, address);
    }

    /** Encodes exactly 20 bytes as a lowercase {@code 0x} address, without a checksum. */
    public static String encodeEvm(byte[] address) {
        return encode(EVM, address);
    }

    private static int requireAddress(String address) {
        if (address == null) throw new IllegalArgumentException("Missing XDC address");
        int start;
        if (address.startsWith(XDC)) {
            start = XDC.length();
        } else if (address.startsWith(EVM)) {
            start = EVM.length();
        } else {
            throw new IllegalArgumentException("Expected an explicit xdc or 0x prefix");
        }
        if (address.length() != start + ADDRESS_BYTES * 2) {
            throw new IllegalArgumentException("Expected a 20-byte XDC address");
        }
        for (int i = start; i < address.length(); i++) {
            if (digit(address.charAt(i)) < 0) throw new IllegalArgumentException("Expected ASCII hexadecimal");
        }
        return start;
    }

    private static int digit(char value) {
        if (value >= '0' && value <= '9') return value - '0';
        if (value >= 'a' && value <= 'f') return value - 'a' + 10;
        if (value >= 'A' && value <= 'F') return value - 'A' + 10;
        return -1;
    }

    private static String encode(String prefix, byte[] address) {
        if (address == null || address.length != ADDRESS_BYTES) {
            throw new IllegalArgumentException("Expected a 20-byte XDC address");
        }
        StringBuilder result = new StringBuilder(prefix);
        for (byte value : address) {
            result.append(HEX.charAt((value & 0xff) >>> 4)).append(HEX.charAt(value & 15));
        }
        return result.toString();
    }
}
