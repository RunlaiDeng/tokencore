package org.consenlabs.tokencore.wallet.address;

import java.util.Locale;
import java.util.Objects;

/**
 * Offline BIP173/BIP350 Bitcoin witness address codec. This represents address
 * syntax only, not wallet ownership, destination policy, or spend support.
 */
public final class BitcoinWitnessAddress {
    private static final int CHECKSUM_SIZE = 6;
    private static final int BECH32 = 1;
    private static final int BECH32M = 0x2bc830a3;

    /** Expected address prefix, not independent evidence of a chain's identity. */
    public enum Prefix {
        MAINNET("bc"),
        /** Bitcoin testnets and signet share this prefix. */
        TESTNET_OR_SIGNET("tb"),
        REGTEST("bcrt");

        private final String hrp;
        Prefix(String hrp) { this.hrp = hrp; }
    }

    private final Prefix prefix;
    private final int version;
    private final byte[] program;

    private BitcoinWitnessAddress(Prefix prefix, int version, byte[] program) {
        this.prefix = prefix;
        this.version = version;
        this.program = program;
    }

    /**
     * Represents an already-known witness program. A syntactically encodable
     * program does not necessarily name a supported or spendable output.
     */
    public static BitcoinWitnessAddress fromProgram(Prefix prefix, int version, byte[] program) {
        Objects.requireNonNull(prefix, "prefix");
        if (program == null) throw new IllegalArgumentException("Missing Bitcoin witness program");
        requireProgram(version, program.length);
        return new BitcoinWitnessAddress(prefix, version, program.clone());
    }

    /**
     * Parses an address under an explicitly selected prefix. Uniform lowercase
     * or uppercase is accepted; whitespace, mixed case, other prefixes, and
     * checksum or padding mismatches are rejected rather than corrected.
     */
    public static BitcoinWitnessAddress decode(Prefix prefix, String value) {
        Objects.requireNonNull(prefix, "prefix");
        int start = prefix.hrp.length() + 1;
        if (value == null || value.length() < start + 1 + 4 + CHECKSUM_SIZE || value.length() > 90) {
            throw new IllegalArgumentException("Invalid Bitcoin witness address length");
        }
        boolean lower = false, upper = false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 33 || c > 126) throw new IllegalArgumentException("Invalid Bitcoin witness address character");
            lower |= c >= 'a' && c <= 'z';
            upper |= c >= 'A' && c <= 'Z';
        }
        if (lower && upper) throw new IllegalArgumentException("Mixed-case Bitcoin witness address");
        String address = value.toLowerCase(Locale.ROOT);
        if (!address.startsWith(prefix.hrp + "1")) {
            throw new IllegalArgumentException("Unexpected Bitcoin witness address prefix");
        }
        int version = Bech32Hash160.ALPHABET.indexOf(address.charAt(start));
        int end = address.length() - CHECKSUM_SIZE;
        int programLength = (end - start - 1) * 5 / 8;
        requireProgram(version, programLength);
        byte[] program = new byte[programLength];
        int checksum = Bech32Hash160.step(Bech32Hash160.prefixState(prefix.hrp), version);
        int accumulator = 0, bits = 0, cursor = 0;
        for (int i = start + 1; i < address.length(); i++) {
            int digit = Bech32Hash160.ALPHABET.indexOf(address.charAt(i));
            if (digit < 0) throw new IllegalArgumentException("Invalid Bitcoin witness address character");
            checksum = Bech32Hash160.step(checksum, digit);
            if (i < end) {
                accumulator = (accumulator << 5) | digit;
                bits += 5;
                if (bits >= 8) {
                    bits -= 8;
                    program[cursor++] = (byte) (accumulator >>> bits);
                    accumulator &= (1 << bits) - 1;
                }
            }
        }
        if (checksum != checksumVariant(version)) {
            throw new IllegalArgumentException("Invalid Bitcoin witness address checksum for its version");
        }
        if (bits >= 5 || accumulator != 0) {
            throw new IllegalArgumentException("Noncanonical Bitcoin witness address padding");
        }
        return new BitcoinWitnessAddress(prefix, version, program);
    }

    public Prefix getPrefix() { return prefix; }
    public int getVersion() { return version; }
    public byte[] getProgram() { return program.clone(); }

    /** Encodes in the canonical lowercase form. */
    public String encode() {
        StringBuilder result = new StringBuilder(prefix.hrp).append('1');
        result.append(Bech32Hash160.ALPHABET.charAt(version));
        int checksum = Bech32Hash160.step(Bech32Hash160.prefixState(prefix.hrp), version);
        int accumulator = 0, bits = 0;
        for (byte b : program) {
            accumulator = (accumulator << 8) | (b & 0xff);
            bits += 8;
            while (bits >= 5) {
                bits -= 5;
                int digit = (accumulator >>> bits) & 31;
                result.append(Bech32Hash160.ALPHABET.charAt(digit));
                checksum = Bech32Hash160.step(checksum, digit);
            }
            accumulator &= (1 << bits) - 1;
        }
        if (bits > 0) {
            int digit = accumulator << (5 - bits);
            result.append(Bech32Hash160.ALPHABET.charAt(digit));
            checksum = Bech32Hash160.step(checksum, digit);
        }
        for (int i = 0; i < CHECKSUM_SIZE; i++) checksum = Bech32Hash160.step(checksum, 0);
        checksum ^= checksumVariant(version);
        for (int i = CHECKSUM_SIZE - 1; i >= 0; i--) {
            result.append(Bech32Hash160.ALPHABET.charAt((checksum >>> (5 * i)) & 31));
        }
        return result.toString();
    }

    private static void requireProgram(int version, int length) {
        if (version < 0 || version > 16) throw new IllegalArgumentException("Invalid Bitcoin witness version");
        if (length < 2 || length > 40 || (version == 0 && length != 20 && length != 32)) {
            throw new IllegalArgumentException("Invalid Bitcoin witness program length for its version");
        }
    }

    private static int checksumVariant(int version) {
        return version == 0 ? BECH32 : BECH32M;
    }
}
