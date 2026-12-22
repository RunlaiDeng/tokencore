package org.consenlabs.tokencore.wallet.address;

import org.bitcoinj.core.Base58;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.util.Arrays;

/** Solana account addresses derived from 32-byte Ed25519 seeds. */
public final class SolanaAddressCreator implements AddressCreator {
    @Override
    public String fromPrivateKey(String seedHex) {
        byte[] seed = decodeSeedHex(seedHex);
        try {
            return fromPrivateKey(seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    @Override
    public String fromPrivateKey(byte[] seed) {
        requireSeed(seed);
        return Base58.encode(new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded());
    }

    /** Accepts exactly 32 bytes; wallet JSON keypair exports and mnemonic bytes are not seeds. */
    public static byte[] decodeSeedHex(String input) {
        String hex = input == null ? "" : input.replaceFirst("^(0x|0X)", "");
        if (!hex.matches("[0-9a-fA-F]{64}")) {
            throw new IllegalArgumentException("Solana seed must contain exactly 32 hexadecimal bytes");
        }
        return NumericUtil.hexToBytes(hex);
    }

    public static void requireSeed(byte[] seed) {
        if (seed == null || seed.length != Ed25519PrivateKeyParameters.KEY_SIZE) {
            throw new IllegalArgumentException("Solana seed must contain exactly 32 bytes");
        }
    }

    public static byte[] decodeAddress(String address) {
        if (address == null || address.length() < 32 || address.length() > 44) {
            throw new IllegalArgumentException("Expected a 32-byte Base58 Solana address");
        }
        byte[] decoded = Base58.decode(address);
        if (decoded.length != 32 || !Base58.encode(decoded).equals(address)) {
            throw new IllegalArgumentException("Expected a canonical 32-byte Base58 Solana address");
        }
        return decoded;
    }
}
