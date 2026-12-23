package org.consenlabs.tokencore.wallet.address;

import com.google.common.io.BaseEncoding;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.ByteUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;

/** FIP-0048/0055 ordinary EAM payment recipient; not a general f4 or actor-ID resolver. */
public final class FilecoinEvmAddress {
    private static final BaseEncoding BASE32 = BaseEncoding.base32().lowerCase().omitPadding();

    /** Address prefixes indicate mainnet/test network family, not a chain ID or replay protection. */
    public enum Network {
        MAINNET('f'), TEST_NETWORK('t');
        private final char prefix;
        Network(char prefix) { this.prefix = prefix; }
    }

    private final Network network;
    private final byte[] payload;

    private FilecoinEvmAddress(Network network, byte[] payload) {
        this.network = Objects.requireNonNull(network, "network");
        // f410 EVM payment destinations cannot embed the masked-ID namespace.
        // Null and low/reserved precompile ranges are not ordinary payment recipients.
        if (payload.length != 20 || (payload[0] == (byte) 0xff && zeros(payload, 1, 12)) ||
                zeros(payload, 0, 19) || (payload[0] == (byte) 0xfe && zeros(payload, 1, 19))) {
            throw new IllegalArgumentException("Filecoin EVM payment requires an ordinary non-reserved Ethereum address");
        }
        this.payload = payload.clone();
    }

    /** Convert exactly a 20-byte 0x address to explicit Filecoin EAM network; validate mixed-case EIP-55. */
    public static FilecoinEvmAddress fromEthereumAddress(Network network, String address) {
        if (address == null || !address.matches("0x[0-9a-fA-F]{40}")) {
            throw new IllegalArgumentException("Expected a 20-byte hexadecimal Ethereum address");
        }
        String body = address.substring(2);
        String lower = body.toLowerCase(Locale.ROOT);
        if (!body.equals(lower) && !body.equals(body.toUpperCase(Locale.ROOT)) &&
                !checksummed(lower).equals(address)) {
            throw new IllegalArgumentException("Wrong Ethereum EIP-55 checksum");
        }
        return new FilecoinEvmAddress(network, NumericUtil.hexToBytes(lower));
    }

    /** Parse the canonical f410f/t410f spelling only, with explicit expected prefix and checksum. */
    public static FilecoinEvmAddress fromFilecoinAddress(Network network, String address) {
        Objects.requireNonNull(network, "network");
        if (address == null || !address.matches("[ft]410f[a-z2-7]{39}") ||
                address.charAt(0) != network.prefix) {
            throw new IllegalArgumentException("Expected a canonical Filecoin EAM address on the selected network");
        }
        String display = address.substring(5);
        byte[] raw = BASE32.decode(display);
        if (raw.length != 24 || !BASE32.encode(raw).equals(display)) {
            throw new IllegalArgumentException("Noncanonical Filecoin EAM address");
        }
        FilecoinEvmAddress decoded = new FilecoinEvmAddress(network, Arrays.copyOf(raw, 20));
        if (!MessageDigest.isEqual(Hash.blake2b(decoded.toBytes(), 32), Arrays.copyOfRange(raw, 20, 24))) {
            throw new IllegalArgumentException("Invalid Filecoin EAM address checksum");
        }
        return decoded;
    }

    public Network getNetwork() { return network; }

    /** Binary delegated address (protocol 4, canonical namespace varint 10, 20-byte payload). */
    public byte[] toBytes() { return ByteUtil.concat(new byte[] {4, 10}, payload); }

    public String toFilecoinAddress() {
        return network.prefix + "410f" + BASE32.encode(ByteUtil.concat(payload, Hash.blake2b(toBytes(), 32)));
    }

    public String toEthereumAddress() { return checksummed(NumericUtil.bytesToHex(payload)); }

    private static boolean zeros(byte[] bytes, int from, int to) {
        for (int i = from; i < to; i++) if (bytes[i] != 0) return false;
        return true;
    }

    private static String checksummed(String lower) {
        String hash = NumericUtil.bytesToHex(Hash.keccak256(lower.getBytes(StandardCharsets.US_ASCII)));
        StringBuilder out = new StringBuilder("0x");
        for (int i = 0; i < lower.length(); i++) {
            char c = lower.charAt(i);
            out.append(Character.digit(hash.charAt(i), 16) >= 8 ? Character.toUpperCase(c) : c);
        }
        return out.toString();
    }
}
