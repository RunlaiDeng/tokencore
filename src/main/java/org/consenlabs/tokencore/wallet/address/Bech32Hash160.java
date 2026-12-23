package org.consenlabs.tokencore.wallet.address;

/** Bech32 checksum and fixed account/witness or explicitly selected contract payload. */
final class Bech32Hash160 {
    private static final String ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    private static final int[] GENERATORS = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};

    private Bech32Hash160() {}

    static byte[] decode(String prefix, boolean witnessV0, String address) {
        return decode(prefix, witnessV0, address, 20);
    }

    /** 32-byte payload is for Cosmos contract addresses, never for the Bitcoin witness API. */
    static byte[] decode(String prefix, boolean witnessV0, String address, int bytes) {
        if ((bytes != 20 && bytes != 32) || (witnessV0 && bytes != 20)) {
            throw new IllegalArgumentException("Unsupported Bech32 payload length");
        }
        int leading = prefix.length() + 1;
        int payloadStart = leading + (witnessV0 ? 1 : 0);
        if (address == null || !address.startsWith(prefix + "1")
                || address.length() > 90
                || address.length() != payloadStart + ((bytes * 8 + 4) / 5) + 6
                || (witnessV0 && address.charAt(leading) != 'q')) {
            throw new IllegalArgumentException("Invalid Bech32 address, prefix, or witness type");
        }
        int checksum = prefixState(prefix);
        byte[] payload = new byte[bytes];
        int accumulator = 0;
        int bits = 0;
        int cursor = 0;
        for (int i = leading; i < address.length(); i++) {
            int digit = ALPHABET.indexOf(address.charAt(i));
            if (digit < 0) throw new IllegalArgumentException("Invalid lowercase Bech32 address");
            checksum = step(checksum, digit);
            if (i >= payloadStart && i < address.length() - 6) {
                accumulator = (accumulator << 5) | digit;
                bits += 5;
                if (bits >= 8) {
                    bits -= 8;
                    payload[cursor++] = (byte) (accumulator >>> bits);
                }
            }
        }
        if (checksum != 1) throw new IllegalArgumentException("Invalid Bech32 checksum");
        if (cursor != payload.length || (accumulator & ((1 << bits) - 1)) != 0) {
            throw new IllegalArgumentException("Noncanonical Bech32 padding");
        }
        return payload;
    }

    static String encode(String prefix, boolean witnessV0, byte[] payload) {
        if (payload == null || payload.length != 20) throw new IllegalArgumentException("Expected 20-byte hash");
        StringBuilder result = new StringBuilder(prefix).append('1');
        int checksum = prefixState(prefix);
        if (witnessV0) {
            result.append('q'); // witness version 0, Bech32 (not Bech32m)
            checksum = step(checksum, 0);
        }
        int accumulator = 0;
        int bits = 0;
        for (byte b : payload) {
            accumulator = (accumulator << 8) | (b & 0xff);
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                int digit = (accumulator >>> bits) & 31;
                result.append(ALPHABET.charAt(digit));
                checksum = step(checksum, digit);
            }
        }
        for (int i = 0; i < 6; i++) checksum = step(checksum, 0);
        checksum ^= 1;
        for (int i = 5; i >= 0; i--) result.append(ALPHABET.charAt((checksum >>> (5 * i)) & 31));
        return result.toString();
    }

    private static int prefixState(String prefix) {
        int state = 1;
        for (int i = 0; i < prefix.length(); i++) state = step(state, prefix.charAt(i) >>> 5);
        state = step(state, 0);
        for (int i = 0; i < prefix.length(); i++) state = step(state, prefix.charAt(i) & 31);
        return state;
    }

    private static int step(int previous, int digit) {
        int top = previous >>> 25;
        int state = ((previous & 0x1ffffff) << 5) ^ digit;
        for (int i = 0; i < GENERATORS.length; i++) {
            if (((top >>> i) & 1) != 0) state ^= GENERATORS[i];
        }
        return state;
    }
}
