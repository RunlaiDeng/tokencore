package org.consenlabs.tokencore.wallet.address;

import java.util.Arrays;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.stellar.sdk.KeyPair;
import org.stellar.sdk.StrKey;

/** Standard Stellar Ed25519 G-addresses. */
public final class StellarAddressCreator implements AddressCreator {
    @Override
    public String fromPrivateKey(String seedHex) {
        String hex = seedHex == null ? "" : seedHex.replaceFirst("^(0x|0X)", "");
        if (!hex.matches("[a-fA-F0-9]{64}")) {
            throw new IllegalArgumentException("Expected 32 hexadecimal Stellar seed bytes");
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
            throw new IllegalArgumentException("Expected a raw 32-byte Stellar Ed25519 seed");
        }
        return KeyPair.fromSecretSeed(seed).getAccountId();
    }

    public static boolean isValid(String accountId) {
        return accountId != null && accountId.matches("G[A-Z2-7]{55}")
                && StrKey.isValidEd25519PublicKey(accountId);
    }
}
