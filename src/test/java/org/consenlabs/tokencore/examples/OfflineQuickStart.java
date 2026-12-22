package org.consenlabs.tokencore.examples;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.AddressCreatorManager;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.transaction.Eip1559Transaction;

import java.math.BigInteger;
import java.util.Arrays;

/** Runnable offline example. The deliberately public fixture key must never hold real assets. */
public final class OfflineQuickStart {
    public static void main(String[] args) {
        byte[] testKey = new byte[32];
        testKey[31] = 2;
        try {
            String evmAddress = AddressCreatorManager.getInstance(ChainType.ETHEREUM, false, Metadata.NONE)
                    .fromPrivateKey(testKey);
            String btcTestnetAddress = AddressCreatorManager.getInstance(ChainType.BITCOIN, false, Metadata.NONE)
                    .fromPrivateKey(testKey);
            System.out.println("EVM address (public fixture): " + NumericUtil.prependHexPrefix(evmAddress));
            System.out.println("Bitcoin testnet address (public fixture): " + btcTestnetAddress);

            BigInteger chainId = BigInteger.valueOf(84532L);
            Eip1559Transaction example = new Eip1559Transaction(chainId, BigInteger.ZERO,
                    BigInteger.valueOf(1_000_000L), BigInteger.valueOf(2_000_000L),
                    BigInteger.valueOf(21_000L), "0x3535353535353535353535353535353535353535",
                    BigInteger.ZERO, "");
            System.out.println("Offline type-2 sample hash (not broadcast): "
                    + example.sign(chainId, testKey).getTxHash());
        } finally {
            Arrays.fill(testKey, (byte) 0);
        }
    }

    private OfflineQuickStart() {}
}
