package org.consenlabs.tokencore.wallet.address;

import org.bitcoinj.core.Base58;
import org.bitcoinj.core.Sha256Hash;
import org.bitcoinj.core.Utils;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.consenlabs.tokencore.foundation.utils.ByteUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.util.Arrays;

/** XRP Ledger classic AccountIDs for explicit Ed25519 signing seeds. */
public final class XrpAddressCreator implements AddressCreator {
    private static final String STANDARD = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    private static final String XRP = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";
    private static final byte[] KEY_TYPE = {(byte) 0xed};

    @Override
    public String fromPrivateKey(String seedHex) {
        String hex = seedHex == null ? "" : seedHex.replaceFirst("^(0x|0X)", "");
        if (!hex.matches("[0-9a-fA-F]{64}")) {
            throw new IllegalArgumentException("XRP Ed25519 signing seed must contain 32 hexadecimal bytes");
        }
        byte[] seed = NumericUtil.hexToBytes(hex);
        try {
            return fromPrivateKey(seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    @Override
    public String fromPrivateKey(byte[] seed) {
        if (seed == null || seed.length != Ed25519PrivateKeyParameters.KEY_SIZE) {
            throw new IllegalArgumentException("XRP Ed25519 signing seed must contain 32 bytes");
        }
        return fromEdPublicKey(new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded());
    }

    public static String fromEdPublicKey(byte[] publicKey) {
        if (publicKey == null || publicKey.length != 32) {
            throw new IllegalArgumentException("Expected a raw 32-byte XRP Ed25519 public key");
        }
        return encodeClassic(Utils.sha256hash160(ByteUtil.concat(KEY_TYPE, publicKey)));
    }

    static String encodeClassic(byte[] accountId) {
        if (accountId.length != 20) {
            throw new IllegalArgumentException("An XRP AccountID must contain 20 bytes");
        }
        return encodeChecked(ByteUtil.concat(new byte[] {0}, accountId));
    }

    static String encodeChecked(byte[] value) {
        byte[] checksum = Arrays.copyOf(Sha256Hash.hashTwice(value), 4);
        return translate(Base58.encode(ByteUtil.concat(value, checksum)), STANDARD, XRP);
    }

    static byte[] decodeChecked(String address) {
        return Base58.decodeChecked(translate(address, XRP, STANDARD));
    }

    public static byte[] decodeClassic(String address) {
        if (address == null || !address.startsWith("r") || address.length() < 25 || address.length() > 35) {
            throw new IllegalArgumentException("Expected an XRP Ledger classic address");
        }
        byte[] checked = decodeChecked(address);
        if (checked.length != 21 || checked[0] != 0) {
            throw new IllegalArgumentException("Invalid XRP AccountID version or length");
        }
        return Arrays.copyOfRange(checked, 1, checked.length);
    }

    private static String translate(String input, String from, String to) {
        StringBuilder result = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            int index = from.indexOf(input.charAt(i));
            if (index < 0) {
                throw new IllegalArgumentException("Invalid XRP Base58 character");
            }
            result.append(to.charAt(index));
        }
        return result.toString();
    }
}
