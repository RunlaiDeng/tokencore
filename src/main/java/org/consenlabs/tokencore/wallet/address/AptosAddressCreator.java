package org.consenlabs.tokencore.wallet.address;

import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.consenlabs.tokencore.foundation.utils.ByteUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.util.Arrays;

/** Aptos original single-key Ed25519 authentication addresses. Rotated account keys are separate. */
public final class AptosAddressCreator implements AddressCreator {
    @Override
    public String fromPrivateKey(String seedHex) {
        String hex = seedHex == null ? "" : seedHex.replaceFirst("^(0x|0X)", "");
        if (!hex.matches("[a-fA-F0-9]{64}")) {
            throw new IllegalArgumentException("Aptos Ed25519 signing seed must contain 32 hexadecimal bytes");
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
            throw new IllegalArgumentException("Aptos Ed25519 signing seed must contain 32 bytes");
        }
        return fromPublicKey(new Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().getEncoded());
    }

    public static String fromPublicKey(byte[] publicKey) {
        if (publicKey == null || publicKey.length != 32) {
            throw new IllegalArgumentException("Aptos Ed25519 public key must contain 32 bytes");
        }
        return MoveAddressBytes.format(hash(ByteUtil.concat(publicKey, new byte[] {0})));
    }

    /** NIST SHA3-256, not Ethereum Keccak-256. */
    public static byte[] hash(byte[] data) {
        SHA3Digest digest = new SHA3Digest(256);
        digest.update(data, 0, data.length);
        byte[] hash = new byte[digest.getDigestSize()];
        digest.doFinal(hash, 0);
        return hash;
    }
}
