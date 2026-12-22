package org.consenlabs.tokencore.wallet.address;

import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;
import org.bitcoinj.core.NetworkParameters;
import org.bitcoinj.core.Utils;
import org.bitcoinj.params.MainNetParams;
import org.bitcoinj.params.RegTestParams;
import org.bitcoinj.params.TestNet3Params;
import org.consenlabs.tokencore.foundation.crypto.BitcoinSecp256k1Key;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

/** Native Bitcoin witness v0 P2WPKH, not the historical P2SH-wrapped adapter. */
public final class BitcoinNativeSegwitAddressCreator implements AddressCreator {
    public enum Network {
        MAINNET("bc", MainNetParams.get()),
        TESTNET("tb", TestNet3Params.get()),
        REGTEST("bcrt", RegTestParams.get());

        private final String prefix;
        private final NetworkParameters parameters;

        Network(String prefix, NetworkParameters parameters) {
            this.prefix = prefix;
            this.parameters = parameters;
        }

        public NetworkParameters parameters() { return parameters; }
    }

    private final Network network;

    public BitcoinNativeSegwitAddressCreator(Network network) {
        this.network = Objects.requireNonNull(network, "network");
    }

    @Override
    public String fromPrivateKey(String seedHex) {
        String hex = seedHex == null ? "" : seedHex.replaceFirst("^(0x|0X)", "");
        if (!hex.matches("[a-fA-F0-9]{64}")) throw new IllegalArgumentException("Expected 32 hexadecimal Bitcoin key bytes");
        byte[] key = NumericUtil.hexToBytes(hex);
        try {
            return fromPrivateKey(key);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    @Override
    public String fromPrivateKey(byte[] key) {
        return fromPublicKey(new BitcoinSecp256k1Key(key).compressedPublicKey());
    }

    public String fromPublicKey(byte[] key) {
        BitcoinSecp256k1Key.requireCompressedPublicKey(key);
        return Bech32Hash160.encode(network.prefix, true, Utils.sha256hash160(key));
    }

    public byte[] decodeAddress(String address) {
        if (address == null || (!address.equals(address.toLowerCase(Locale.ROOT))
                && !address.equals(address.toUpperCase(Locale.ROOT)))) {
            throw new IllegalArgumentException("Bitcoin Bech32 address must not mix case");
        }
        return Bech32Hash160.decode(network.prefix, true, address.toLowerCase(Locale.ROOT));
    }
}
