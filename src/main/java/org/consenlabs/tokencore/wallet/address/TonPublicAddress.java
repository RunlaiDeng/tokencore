package org.consenlabs.tokencore.wallet.address;

import java.util.Base64;
import java.util.Locale;
import java.util.regex.Pattern;

/** Offline TEP-2 addr_std formatting for the TON basechain and masterchain only. */
public final class TonPublicAddress {
    private static final Pattern RAW = Pattern.compile("(0|-1):[0-9a-fA-F]{64}");
    private static final Pattern STANDARD = Pattern.compile("[A-Za-z0-9+/]{48}");
    private static final Pattern URL_SAFE = Pattern.compile("[A-Za-z0-9_-]{48}");
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private TonPublicAddress() {}

    /** Validate raw syntax and return its lowercase spelling. Raw addresses have no flags. */
    public static String normalizeRaw(String raw) {
        if (raw == null || raw.length() < 66 || raw.length() > 67 || !RAW.matcher(raw).matches()) {
            throw new IllegalArgumentException("Expected a TON basechain or masterchain raw address");
        }
        return raw.toLowerCase(Locale.ROOT);
    }

    /** Convert raw text using caller-selected flags; neither flag establishes network state. */
    public static String encodeFriendly(String raw, boolean bounceable, boolean testOnly, boolean urlSafe) {
        String canonical = normalizeRaw(raw);
        int colon = canonical.indexOf(':');
        byte[] bytes = new byte[36];
        bytes[0] = (byte) ((bounceable ? 0x11 : 0x51) | (testOnly ? 0x80 : 0));
        bytes[1] = (byte) (colon == 2 ? -1 : 0);
        for (int i = 0; i < 32; i++) {
            int at = colon + 1 + 2 * i;
            bytes[i + 2] = (byte) (Character.digit(canonical.charAt(at), 16) * 16
                    + Character.digit(canonical.charAt(at + 1), 16));
        }
        int crc = crc16(bytes);
        bytes[34] = (byte) (crc >>> 8);
        bytes[35] = (byte) crc;
        return (urlSafe ? Base64.getUrlEncoder() : Base64.getEncoder()).encodeToString(bytes);
    }

    /** Parse either complete Base64 alphabet, preserving both friendly-format flags. */
    public static Friendly decodeFriendly(String friendly) {
        if (friendly == null || friendly.length() != 48) {
            throw new IllegalArgumentException("Expected a 48-character TON friendly address");
        }
        Base64.Decoder decoder;
        if (STANDARD.matcher(friendly).matches()) {
            decoder = Base64.getDecoder();
        } else if (URL_SAFE.matcher(friendly).matches()) {
            decoder = Base64.getUrlDecoder();
        } else {
            throw new IllegalArgumentException("Invalid TON friendly address alphabet");
        }
        byte[] bytes = decoder.decode(friendly);
        int flag = bytes[0] & 0xff;
        int baseFlag = flag & 0x7f;
        if (baseFlag != 0x11 && baseFlag != 0x51) {
            throw new IllegalArgumentException("Unsupported TON friendly address tag");
        }
        int workchain = bytes[1];
        if (workchain != 0 && workchain != -1) {
            throw new IllegalArgumentException("Unsupported TON workchain");
        }
        if (crc16(bytes) != ((bytes[34] & 0xff) << 8 | (bytes[35] & 0xff))) {
            throw new IllegalArgumentException("TON friendly address checksum mismatch");
        }
        char[] account = new char[64];
        for (int i = 0; i < 32; i++) {
            int value = bytes[i + 2] & 0xff;
            account[2 * i] = HEX[value >>> 4];
            account[2 * i + 1] = HEX[value & 0xf];
        }
        return new Friendly(workchain, new String(account), baseFlag == 0x11, (flag & 0x80) != 0);
    }

    private static int crc16(byte[] bytes) {
        // TEP-2 uses CRC-16/XMODEM (polynomial 0x1021, initial value zero).
        int crc = 0;
        for (int i = 0; i < 34; i++) {
            crc ^= (bytes[i] & 0xff) << 8;
            for (int bit = 0; bit < 8; bit++) {
                crc = ((crc << 1) ^ ((crc & 0x8000) == 0 ? 0 : 0x1021)) & 0xffff;
            }
        }
        return crc;
    }

    /** A decoded friendly address: flags are retained when re-encoding. */
    public static final class Friendly {
        private final int workchain;
        private final String accountHex;
        private final boolean bounceable;
        private final boolean testOnly;

        private Friendly(int workchain, String accountHex, boolean bounceable, boolean testOnly) {
            this.workchain = workchain;
            this.accountHex = accountHex;
            this.bounceable = bounceable;
            this.testOnly = testOnly;
        }

        public int workchain() { return workchain; }
        public String accountHex() { return accountHex; }
        public boolean isBounceable() { return bounceable; }
        public boolean isTestOnly() { return testOnly; }

        /** A raw spelling cannot carry the friendly-format flags. */
        public String toRaw() { return workchain + ":" + accountHex; }

        public String toFriendly(boolean urlSafe) {
            return encodeFriendly(toRaw(), bounceable, testOnly, urlSafe);
        }
    }
}
