package org.consenlabs.tokencore.wallet.address;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import org.bitcoinj.core.Base58;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

/** Polkadot SS58 prefix 0 for AccountId32; raw-seed derivation is Ed25519 only. */
public final class PolkadotSs58AddressCreator implements AddressCreator {
    private static final byte[] SS58_PREFIX = "SS58PRE".getBytes(StandardCharsets.US_ASCII);

    @Override
    public String fromPrivateKey(String seedHex) {
        String hex = seedHex == null ? "" : seedHex.replaceFirst("^(0x|0X)", "");
        if (!hex.matches("[a-fA-F0-9]{64}")) {
            throw new IllegalArgumentException("Expected 32 hexadecimal Polkadot Ed25519 seed bytes");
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
        if (seed == null || seed.length != 32) {
            throw new IllegalArgumentException("Expected a raw 32-byte Polkadot Ed25519 seed");
        }
        return fromAccountId(new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded());
    }

    /** Encodes an AccountId32, including recipients whose key type is not Ed25519. */
    public static String fromAccountId(byte[] accountId) {
        if (accountId == null || accountId.length != 32) {
            throw new IllegalArgumentException("Expected a 32-byte Polkadot account ID");
        }
        byte[] address = new byte[35];
        System.arraycopy(accountId, 0, address, 1, 32);
        byte[] hash = checksum(address);
        System.arraycopy(hash, 0, address, 33, 2);
        return Base58.encode(address);
    }

    /** Validates checksum, canonical Base58 length, and the Polkadot prefix. */
    public static byte[] decode(String address) {
        if (address == null || address.length() < 35 || address.length() > 48) {
            throw new IllegalArgumentException("Expected a Polkadot SS58 AccountId32");
        }
        byte[] raw = Base58.decode(address);
        if (raw.length != 35 || raw[0] != 0 || !Base58.encode(raw).equals(address)
                || !MessageDigest.isEqual(checksum(raw), Arrays.copyOfRange(raw, 33, 35))) {
            throw new IllegalArgumentException("Invalid Polkadot SS58 address or checksum");
        }
        return Arrays.copyOfRange(raw, 1, 33);
    }

    private static byte[] checksum(byte[] data) {
        byte[] input = new byte[SS58_PREFIX.length + 33];
        System.arraycopy(SS58_PREFIX, 0, input, 0, SS58_PREFIX.length);
        System.arraycopy(data, 0, input, SS58_PREFIX.length, 33);
        return Arrays.copyOf(Hash.blake2b(input, 512), 2);
    }
}
