package org.consenlabs.tokencore.wallet.transaction;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.CosmosAddressCreator;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CosmosBankSendTest {
    // Reference: @cosmjs/proto-signing 0.39.0 + cosmjs-types 0.11.0, offline SIGN_MODE_DIRECT.
    private static final String KEY = "0000000000000000000000000000000000000000000000000000000000000002";
    private static final String FROM = "cosmos1q6hag67dl53wl99vzg42z8eyzfz2xlkvsrxukv";
    private static final String TO = "cosmos10ht9tyks4vh7p5p904t340cr9nvahy7u8e84x9";
    private static final String CHAIN = "cosmos-offline-1";

    @Test
    void matchesReferenceAddressAndDirectSignTxRaw() {
        byte[] key = NumericUtil.hexToBytes(KEY);
        assertEquals(FROM, new CosmosAddressCreator("cosmos").fromPrivateKey(key));
        TxSignResult result = tx(TO, BigInteger.valueOf(12_345_678)).sign(CHAIN, key);
        assertEquals("CqgBCpEBChwvY29zbW9zLmJhbmsudjFiZXRhMS5Nc2dTZW5kEnEKLWNvc21vczFxNmhhZzY3ZGw1M3dsOTl2emc0"
                + "Mno4ZXl6ZnoyeGxrdnNyeHVrdhItY29zbW9zMTBodDl0eWtzNHZoN3A1cDkwNHQzNDBjcjludmFoeTd1OGU4NHg5GhEKBXVhdG9tEgg"
                + "xMjM0NTY3OBIOb2ZmbGluZSB2ZWN0b3IY5K8aEmYKUApGCh8vY29zbW9zLmNyeXB0by5zZWNwMjU2azEuUHViS2V5EiMKIQLGBH+"
                + "UQe19bTBFQG6VwHzYXHeOS4zvPKerrAm5XHCe5RIECgIIARgTEhIKDAoFdWF0b20SAzY1MBDAqQcaQHM9Dha97NCo61roXQwR8"
                + "uG3BtCt9A7YYLOBUsmP+03/TjzanvFBALK2tklRQXHFPsX22Hb50lwqNz+kzHfkwk8=", result.getSignedTx());
        assertEquals("61BFC40171D7DE2283891452369F706A326149709451C957CF61A2143EA44587", result.getTxHash());
    }

    @Test
    void rejectsInvalidChecksumWrongChainWrongKeyAndAmount() {
        assertThrows(IllegalArgumentException.class, () -> tx(TO.substring(0, TO.length() - 1) + "p", BigInteger.ONE));
        assertThrows(IllegalArgumentException.class, () -> tx(TO, BigInteger.valueOf(-1)));
        byte[] saved = NumericUtil.hexToBytes(KEY);
        assertThrows(IllegalArgumentException.class, () -> tx(TO, BigInteger.ONE).sign("wrong-chain", saved));
        byte[] wrong = saved.clone();
        wrong[31] = 3;
        assertThrows(IllegalArgumentException.class, () -> tx(TO, BigInteger.ONE).sign(CHAIN, wrong));
    }

    private static CosmosBankSend tx(String recipient, BigInteger amount) {
        return new CosmosBankSend("cosmos", CHAIN, FROM, recipient, "uatom", amount, "uatom",
                BigInteger.valueOf(650), BigInteger.valueOf(11), BigInteger.valueOf(19),
                BigInteger.valueOf(120_000), "offline vector", BigInteger.valueOf(432_100));
    }
}
