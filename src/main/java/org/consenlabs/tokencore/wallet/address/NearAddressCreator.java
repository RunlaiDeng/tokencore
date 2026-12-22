package org.consenlabs.tokencore.wallet.address;

import java.util.Arrays;
import java.util.regex.Pattern;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

/** NEAR Ed25519 native implicit account identity; named accounts must already be provisioned. */
public final class NearAddressCreator implements AddressCreator {
    private static final Pattern CLASSIC_ACCOUNT = Pattern.compile("[a-z0-9]+(?:[._-][a-z0-9]+)*");
    private static final Pattern IMPLICIT_ACCOUNT = Pattern.compile("[a-f0-9]{64}");

    @Override
    public String fromPrivateKey(String seedHex) {
        String hex = seedHex == null ? "" : seedHex.replaceFirst("^(0x|0X)", "");
        if (!hex.matches("[a-fA-F0-9]{64}")) {
            throw new IllegalArgumentException("Expected 32 hexadecimal NEAR seed bytes");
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
            throw new IllegalArgumentException("Expected a raw 32-byte NEAR Ed25519 seed");
        }
        return fromPublicKey(new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded());
    }

    public static String fromPublicKey(byte[] publicKey) {
        if (publicKey == null || publicKey.length != 32) {
            throw new IllegalArgumentException("Expected a 32-byte NEAR Ed25519 public key");
        }
        return NumericUtil.bytesToHex(publicKey);
    }

    public static boolean isValid(String accountId) {
        return accountId != null && accountId.length() >= 2 && accountId.length() <= 64
                && CLASSIC_ACCOUNT.matcher(accountId).matches()
                && !accountId.matches("0x[a-f0-9]{40}");
    }

    public static boolean isImplicit(String accountId) {
        return accountId != null && IMPLICIT_ACCOUNT.matcher(accountId).matches();
    }
}
