package org.consenlabs.tokencore.wallet.address;

import org.bitcoinj.core.ECKey;
import org.bitcoinj.core.Utils;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.math.BigInteger;
import java.util.Arrays;

/** Standard Cosmos SDK 20-byte secp256k1 account addresses (not Ethermint addresses). */
public final class CosmosAddressCreator implements AddressCreator {
    private final String prefix;

    public CosmosAddressCreator(String prefix) {
        if (prefix == null || !prefix.matches("[a-z][a-z0-9]{0,50}")) {
            throw new IllegalArgumentException("Invalid lowercase Cosmos Bech32 account prefix");
        }
        this.prefix = prefix;
    }

    @Override
    public String fromPrivateKey(String hex) {
        String clean = hex == null ? "" : hex.replaceFirst("^(0x|0X)", "");
        if (!clean.matches("[a-fA-F0-9]{64}")) {
            throw new IllegalArgumentException("Cosmos secp256k1 key must contain 32 hexadecimal bytes");
        }
        byte[] key = NumericUtil.hexToBytes(clean);
        try {
            return fromPrivateKey(key);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    @Override
    public String fromPrivateKey(byte[] key) {
        if (key == null || key.length != 32) {
            throw new IllegalArgumentException("Cosmos secp256k1 key must contain 32 bytes");
        }
        BigInteger scalar = new BigInteger(1, key);
        if (scalar.signum() == 0 || scalar.compareTo(ECKey.CURVE.getN()) >= 0) {
            throw new IllegalArgumentException("Invalid Cosmos secp256k1 signing-key scalar");
        }
        return fromPublicKey(ECKey.fromPrivate(scalar, true).getPubKey());
    }

    public String fromPublicKey(byte[] compressed) {
        if (compressed == null || compressed.length != 33 || (compressed[0] != 2 && compressed[0] != 3)) {
            throw new IllegalArgumentException("Expected a compressed Cosmos secp256k1 public key");
        }
        return Bech32Hash160.encode(prefix, false, Utils.sha256hash160(compressed));
    }

    /** Validates canonical Bech32 and returns the 20-byte account identifier. */
    public byte[] decodeAddress(String address) {
        return Bech32Hash160.decode(prefix, false, address);
    }
}
