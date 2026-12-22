package org.consenlabs.tokencore.wallet.address;

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.ByteUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.util.Arrays;

/** Sui Ed25519 by default; ML-DSA-65 uses a separate, explicit Sui-only seed. */
public final class SuiAddressCreator implements AddressCreator {
    public static final int ED25519_FLAG = 0;
    public static final int ML_DSA_65_FLAG = 7;
    public static final int ML_DSA_65_PUBLIC_KEY_BYTES = 1952;

    @Override
    public String fromPrivateKey(String seedHex) {
        String raw = seedHex == null ? "" : seedHex.replaceFirst("^(0x|0X)", "");
        if (!raw.matches("[A-Fa-f0-9]{64}")) {
            throw new IllegalArgumentException("Sui Ed25519 seed must contain 32 hexadecimal bytes");
        }
        byte[] seed = NumericUtil.hexToBytes(raw);
        try {
            return fromPrivateKey(seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    @Override
    public String fromPrivateKey(byte[] seed) {
        requireSeed(seed);
        return fromPublicKey(ED25519_FLAG, new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded());
    }

    public String fromMldsa65Seed(byte[] suiOnlySeed) {
        requireSeed(suiOnlySeed);
        byte[] workingSeed = suiOnlySeed.clone();
        MLDSAPrivateKeyParameters key = null;
        try {
            key = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, workingSeed);
            return fromPublicKey(ML_DSA_65_FLAG, key.getPublicKey());
        } finally {
            if (key != null) {
                key.destroy();
            }
            Arrays.fill(workingSeed, (byte) 0);
        }
    }

    public static String fromPublicKey(int scheme, byte[] key) {
        int length;
        switch (scheme) {
            case ED25519_FLAG:
                length = 32;
                break;
            case ML_DSA_65_FLAG:
                length = ML_DSA_65_PUBLIC_KEY_BYTES;
                break;
            default:
                throw new IllegalArgumentException("Unsupported Sui signing scheme");
        }
        if (key == null || key.length != length) {
            throw new IllegalArgumentException("Invalid Sui public key length for the selected scheme");
        }
        return MoveAddressBytes.format(Hash.blake2b(ByteUtil.concat(new byte[] {(byte) scheme}, key), 256));
    }

    public static void requireSeed(byte[] seed) {
        if (seed == null || seed.length != 32) {
            throw new IllegalArgumentException("Sui signing seed must contain 32 bytes");
        }
    }
}
