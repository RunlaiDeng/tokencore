package org.consenlabs.tokencore.wallet.address;

import org.bitcoinj.core.ECKey;
import org.bitcoinj.core.Utils;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.util.Arrays;

/** Standard Cosmos SDK 20-byte secp256k1 account addresses (not Ethermint addresses). */
public final class CosmosAddressCreator implements AddressCreator {
    private static final String ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    private static final int[] GENERATORS = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    private final String prefix;

    public CosmosAddressCreator(String prefix) {
        if (prefix == null || !prefix.matches("[a-z][a-z0-9]{0,50}")) {
            throw new IllegalArgumentException("Invalid lowercase Cosmos Bech32 account prefix");
        }
        this.prefix = prefix;
    }

    @Override
    public String fromPrivateKey(String hex) {
        String clean = hex == null ? "" : hex.replaceFirst("^(0x|0X)", "");
        if (!clean.matches("[a-fA-F0-9]{64}")) {
            throw new IllegalArgumentException("Cosmos secp256k1 key must contain 32 hexadecimal bytes");
        }
        byte[] key = NumericUtil.hexToBytes(clean);
        try {
            return fromPrivateKey(key);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    @Override
    public String fromPrivateKey(byte[] key) {
        if (key == null || key.length != 32) {
            throw new IllegalArgumentException("Cosmos secp256k1 key must contain 32 bytes");
        }
        return fromPublicKey(ECKey.fromPrivate(key, true).getPubKey());
    }

    public String fromPublicKey(byte[] compressed) {
        if (compressed == null || compressed.length != 33 || (compressed[0] != 2 && compressed[0] != 3)) {
            throw new IllegalArgumentException("Expected a compressed Cosmos secp256k1 public key");
        }
        return encode(Utils.sha256hash160(compressed));
    }

    /** Validates canonical Bech32 and returns the 20-byte account identifier. */
    public byte[] decodeAddress(String address) {
        if (address == null || !address.startsWith(prefix + "1") || address.length() != prefix.length() + 39) {
            throw new IllegalArgumentException("Invalid Cosmos account address or prefix");
        }
        int[] digits = new int[38];
        int checksum = prefixState();
        for (int i = 0; i < digits.length; i++) {
            int digit = ALPHABET.indexOf(address.charAt(prefix.length() + 1 + i));
            if (digit < 0) {
                throw new IllegalArgumentException("Invalid lowercase Cosmos Bech32 address");
            }
            digits[i] = digit;
            checksum = step(checksum, digit);
        }
        if (checksum != 1) {
            throw new IllegalArgumentException("Invalid Cosmos Bech32 checksum");
        }
        byte[] payload = new byte[20];
        int accumulator = 0;
        int bits = 0;
        int cursor = 0;
        for (int i = 0; i < 32; i++) {
            accumulator = (accumulator << 5) | digits[i];
            bits += 5;
            if (bits >= 8) {
                bits -= 8;
                payload[cursor++] = (byte) (accumulator >>> bits);
            }
        }
        return payload;
    }

    private String encode(byte[] payload) {
        StringBuilder result = new StringBuilder(prefix).append('1');
        int checksum = prefixState();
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
        for (int i = 0; i < 6; i++) {
            checksum = step(checksum, 0);
        }
        checksum ^= 1;
        for (int i = 5; i >= 0; i--) {
            result.append(ALPHABET.charAt((checksum >>> (5 * i)) & 31));
        }
        return result.toString();
    }

    private int prefixState() {
        int state = 1;
        for (int i = 0; i < prefix.length(); i++) {
            state = step(state, prefix.charAt(i) >>> 5);
        }
        state = step(state, 0);
        for (int i = 0; i < prefix.length(); i++) {
            state = step(state, prefix.charAt(i) & 31);
        }
        return state;
    }

    private static int step(int previous, int digit) {
        int top = previous >>> 25;
        int state = ((previous & 0x1ffffff) << 5) ^ digit;
        for (int i = 0; i < GENERATORS.length; i++) {
            if (((top >>> i) & 1) != 0) {
                state ^= GENERATORS[i];
            }
        }
        return state;
    }
}
