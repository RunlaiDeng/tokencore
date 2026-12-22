package org.consenlabs.tokencore.bitcoin;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;

/** Test-only adapter for public Bitcoin SDK fixtures. */
public final class BitcoinPsbtInteropDriver {
    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private BitcoinPsbtInteropDriver() {}

    public static void main(String[] args) throws IOException {
        if (!BitcoinTaprootPsbt.class.getProtectionDomain().getCodeSource().getLocation().getPath().endsWith(".jar")) {
            throw new IllegalStateException("Interop must exercise the packaged Bitcoin module JAR");
        }
        Properties input = new Properties();
        input.load(System.in);
        byte[] scalar = hex(input, "scalar");
        try {
            BitcoinTaprootPsbt.SignedSpend result = sign(input, "", scalar);
            System.out.println(encodeHex(result.rawTransaction()));
            System.out.println(result.transactionId());
            System.out.println(result.feeSats());
        } finally {
            Arrays.fill(scalar, (byte)0);
        }
    }

    static BitcoinTaprootPsbt.SignedSpend sign(Properties p, String prefix, byte[] scalar) {
        return BitcoinTaprootPsbt.signReviewedInputs(hex(p, prefix + "psbt"), hex(p, prefix + "unsigned"),
                prevouts(p, prefix), Long.parseLong(p.getProperty(prefix + "fee")), scalar);
    }

    static List<BitcoinTaprootPsbt.TrustedPrevout> prevouts(Properties p, String prefix) {
        int count = Integer.parseInt(p.getProperty(prefix + "count"));
        if (count < 1 || count > 4) throw new IllegalArgumentException("Unexpected fixture input count");
        List<BitcoinTaprootPsbt.TrustedPrevout> result = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            String key = prefix + "input." + i + ".";
            result.add(new BitcoinTaprootPsbt.TrustedPrevout(p.getProperty(key + "txid"),
                    Long.parseLong(p.getProperty(key + "vout")), Long.parseLong(p.getProperty(key + "sats")),
                    hex(p, key + "script")));
        }
        return result;
    }

    static byte[] hex(Properties p, String key) { return decodeHex(p.getProperty(key)); }

    static byte[] decodeHex(String input) {
        if (input == null || (input.length() & 1) != 0 || input.length() > 8192) {
            throw new IllegalArgumentException("Invalid fixture hex length");
        }
        byte[] bytes = new byte[input.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            int hi = Character.digit(input.charAt(i * 2), 16), lo = Character.digit(input.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) throw new IllegalArgumentException("Invalid fixture hex");
            bytes[i] = (byte)((hi << 4) | lo);
        }
        return bytes;
    }

    private static String encodeHex(byte[] input) {
        char[] out = new char[input.length * 2];
        for (int i = 0; i < input.length; i++) {
            out[i * 2] = HEX[(input[i] >>> 4) & 15]; out[i * 2 + 1] = HEX[input[i] & 15];
        }
        return new String(out);
    }
}
