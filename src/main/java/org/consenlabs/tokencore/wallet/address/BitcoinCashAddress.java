package org.consenlabs.tokencore.wallet.address;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import org.bitcoinj.core.Utils;
import org.consenlabs.tokencore.foundation.crypto.BitcoinSecp256k1Key;

/** Explicit-network CashAddress for ordinary BCH P2PKH20, P2SH20 and P2SH32 destinations. */
public final class BitcoinCashAddress {
    private static final String ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    private static final long[] GENERATORS = {0x98f2bc8e61L, 0x79b76d99e2L, 0xf33e5fb3c4L, 0xae2eabe2a8L, 0x1e4f43e470L};

    public enum Network {
        MAINNET("bitcoincash"), TESTNET("bchtest"), REGTEST("bchreg");
        private final String prefix;
        Network(String prefix) { this.prefix = prefix; }
    }

    public enum Type {
        P2PKH(0, 20), P2SH20(8, 20), P2SH32(11, 32);
        private final int version, bytes;
        Type(int version, int bytes) { this.version = version; this.bytes = bytes; }
    }

    private final Network network;
    private final Type type;
    private final byte[] hash;

    private BitcoinCashAddress(Network network, Type type, byte[] hash) {
        this.network = Objects.requireNonNull(network, "network");
        this.type = Objects.requireNonNull(type, "type");
        if (hash == null || hash.length != type.bytes) throw new IllegalArgumentException("Invalid BCH address hash length");
        this.hash = hash.clone();
    }

    public static BitcoinCashAddress fromHash(Network network, Type type, byte[] hash) {
        return new BitcoinCashAddress(network, type, hash);
    }

    /** Compressed secp256k1 P2PKH; existing legacy address/keystore IDs are not rewritten. */
    public static BitcoinCashAddress fromPrivateKey(Network network, byte[] privateKey) {
        byte[] pub = new BitcoinSecp256k1Key(privateKey).compressedPublicKey();
        return fromHash(network, Type.P2PKH, Utils.sha256hash160(pub));
    }

    /**
     * Explicit required prefix and expected network. No visually ambiguous BTC-compatible Base58,
     * prefixless body, SLP/CashTokens recipient, unknown version or automatic correction.
     */
    public static BitcoinCashAddress decode(Network network, String value) {
        Objects.requireNonNull(network, "network");
        if (value == null || value.length() > 73 ||
                (!value.equals(value.toLowerCase(Locale.ROOT)) && !value.equals(value.toUpperCase(Locale.ROOT)))) {
            throw new IllegalArgumentException("Invalid BCH CashAddress spelling");
        }
        String address = value.toLowerCase(Locale.ROOT);
        String prefix = network.prefix + ":";
        if (!address.startsWith(prefix)) throw new IllegalArgumentException("BCH CashAddress network prefix mismatch");
        String body = address.substring(prefix.length());
        if (body.length() != 42 && body.length() != 61) throw new IllegalArgumentException("Unsupported BCH CashAddress payload length");
        int[] symbols = new int[body.length()];
        for (int i = 0; i < symbols.length; i++) {
            symbols[i] = ALPHABET.indexOf(body.charAt(i));
            if (symbols[i] < 0) throw new IllegalArgumentException("Invalid BCH CashAddress character");
        }
        if (checksum(network.prefix, symbols) != 0) throw new IllegalArgumentException("Invalid BCH CashAddress checksum");
        int[] payload = convert(Arrays.copyOf(symbols, symbols.length - 8), 5, 8, false);
        Type type = null;
        for (Type t : Type.values()) if (payload[0] == t.version && payload.length == t.bytes + 1) type = t;
        if (type == null) throw new IllegalArgumentException("Unsupported BCH CashAddress version (token-aware, size or reserved type)");
        byte[] hash = new byte[type.bytes];
        for (int i = 0; i < hash.length; i++) hash[i] = (byte) payload[i + 1];
        BitcoinCashAddress decoded = new BitcoinCashAddress(network, type, hash);
        if (!decoded.encode().equals(address)) throw new IllegalArgumentException("Noncanonical BCH CashAddress encoding");
        return decoded;
    }

    public Network getNetwork() { return network; }
    public Type getType() { return type; }

    public String encode() {
        int[] payload = new int[hash.length + 1];
        payload[0] = type.version;
        for (int i = 0; i < hash.length; i++) payload[i + 1] = hash[i] & 0xff;
        int[] symbols = convert(payload, 8, 5, true);
        long check = checksum(network.prefix, Arrays.copyOf(symbols, symbols.length + 8));
        StringBuilder result = new StringBuilder(network.prefix).append(':');
        for (int symbol : symbols) result.append(ALPHABET.charAt(symbol));
        for (int i = 7; i >= 0; i--) result.append(ALPHABET.charAt((int)(check >>> (5 * i) & 31)));
        return result.toString();
    }

    public byte[] lockingBytecode() {
        if (type == Type.P2PKH) {
            byte[] script = new byte[25];
            script[0] = 0x76; script[1] = (byte)0xa9; script[2] = 20;
            System.arraycopy(hash, 0, script, 3, 20);
            script[23] = (byte)0x88; script[24] = (byte)0xac;
            return script;
        }
        byte[] script = new byte[hash.length + 3];
        script[0] = (byte)(type == Type.P2SH20 ? 0xa9 : 0xaa);
        script[1] = (byte)hash.length;
        System.arraycopy(hash, 0, script, 2, hash.length);
        script[script.length - 1] = (byte)0x87;
        return script;
    }

    private static long checksum(String prefix, int[] symbols) {
        long check = 1;
        for (int i = 0; i < prefix.length(); i++) check = step(check, prefix.charAt(i) & 31);
        check = step(check, 0);
        for (int symbol : symbols) check = step(check, symbol);
        return check ^ 1;
    }

    private static long step(long c, int value) {
        long high = c >>> 35;
        long next = ((c & 0x07ffffffffL) << 5) ^ value;
        for (int i = 0; i < 5; i++) if (((high >>> i) & 1) != 0) next ^= GENERATORS[i];
        return next;
    }

    private static int[] convert(int[] values, int from, int to, boolean pad) {
        int accumulator = 0, bits = 0, mask = (1 << to) - 1;
        int accumulatorMask = (1 << (from + to - 1)) - 1;
        List<Integer> converted = new ArrayList<>();
        for (int value : values) {
            if (value < 0 || (value >>> from) != 0) throw new IllegalArgumentException("Invalid BCH address payload");
            accumulator = ((accumulator << from) | value) & accumulatorMask;
            bits += from;
            while (bits >= to) {
                bits -= to;
                converted.add((accumulator >>> bits) & mask);
            }
        }
        if (pad && bits != 0) converted.add((accumulator << (to - bits)) & mask);
        if (!pad && (bits >= from || ((accumulator << (to - bits)) & mask) != 0)) {
            throw new IllegalArgumentException("Noncanonical BCH CashAddress padding");
        }
        return converted.stream().mapToInt(Integer::intValue).toArray();
    }
}
