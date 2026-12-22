package org.consenlabs.tokencore.wallet.transaction;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Collections;
import java.util.Locale;
import java.util.Properties;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.BitcoinNativeSegwitAddressCreator;
import org.junit.jupiter.api.Test;

import static org.consenlabs.tokencore.wallet.address.BitcoinNativeSegwitAddressCreator.Network.MAINNET;
import static org.consenlabs.tokencore.wallet.address.BitcoinNativeSegwitAddressCreator.Network.REGTEST;
import static org.consenlabs.tokencore.wallet.address.BitcoinNativeSegwitAddressCreator.Network.TESTNET;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class BitcoinNativeSegwitPaymentTest {
    private static final String FIRST = "5555555555555555555555555555555555555555555555555555555555555555";
    private static final String SECOND = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String BIP173_PUBKEY = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    private static final String BIP173_MAIN = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";

    @Test
    void matchesPublishedBip173AddressesAndRejectsWrongCaseOrChecksum() {
        BitcoinNativeSegwitAddressCreator addr = new BitcoinNativeSegwitAddressCreator(MAINNET);
        byte[] key = NumericUtil.hexToBytes(BIP173_PUBKEY);
        assertEquals(BIP173_MAIN, addr.fromPublicKey(key));
        assertEquals(BIP173_MAIN, addr.fromPrivateKey(key(1)));
        assertEquals("tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
                new BitcoinNativeSegwitAddressCreator(TESTNET).fromPublicKey(key));
        assertArrayEquals(addr.decodeAddress(BIP173_MAIN), addr.decodeAddress(BIP173_MAIN.toUpperCase(Locale.ROOT)));
        assertThrows(IllegalArgumentException.class, () -> addr.decodeAddress(BIP173_MAIN.replace("qw", "Qw")));
        assertThrows(IllegalArgumentException.class, () -> addr.decodeAddress(BIP173_MAIN.substring(0, 41) + "p"));
    }

    @Test
    void matchesTwoInputBip143WireAndIds() throws IOException {
        Properties p = fixture();
        byte[] key = key(2);
        assertEquals(p.getProperty("sender"), new BitcoinNativeSegwitAddressCreator(REGTEST).fromPrivateKey(key));
        TxSignResult signed = payment(p).sign(REGTEST, key);
        assertEquals(p.getProperty("transaction"), signed.getSignedTx());
        assertEquals(p.getProperty("id"), signed.getTxHash());
        assertEquals(p.getProperty("wtxid"), signed.getWtxID());
        assertArrayEquals(key(2), key);
    }

    @Test
    void rejectsWrongSignerNetworkInputScriptDuplicateOrDustChange() throws IOException {
        Properties p = fixture();
        BitcoinNativeSegwitPayment payment = payment(p);
        assertThrows(IllegalArgumentException.class, () -> payment.sign(TESTNET, key(2)));
        assertThrows(IllegalArgumentException.class, () -> payment.sign(REGTEST, key(3)));
        assertThrows(IllegalArgumentException.class, () -> payment.sign(REGTEST, new byte[32]));
        BitcoinNativeSegwitPayment.Input input = new BitcoinNativeSegwitPayment.Input(FIRST, 1, 151801, p.getProperty("script"));
        assertThrows(IllegalArgumentException.class, () -> new BitcoinNativeSegwitPayment(REGTEST, Arrays.asList(input, input),
                p.getProperty("sender"), p.getProperty("recipient"), 150000, 1800));
        assertThrows(IllegalArgumentException.class, () -> new BitcoinNativeSegwitPayment(REGTEST, Collections.singletonList(input),
                p.getProperty("sender"), p.getProperty("recipient"), 150000, 1800)); // only 1 sat change
        assertThrows(IllegalArgumentException.class, () -> new BitcoinNativeSegwitPayment(REGTEST, Collections.singletonList(input),
                p.getProperty("recipient"), p.getProperty("sender"), 150000, 1800));
        assertThrows(IllegalArgumentException.class, () -> new BitcoinNativeSegwitPayment(REGTEST, Collections.singletonList(input),
                p.getProperty("sender"), p.getProperty("recipient"), 150002, 1800));
    }

    private static BitcoinNativeSegwitPayment payment(Properties p) {
        return new BitcoinNativeSegwitPayment(REGTEST, Arrays.asList(
                new BitcoinNativeSegwitPayment.Input(FIRST, 1, 75_000, p.getProperty("script")),
                new BitcoinNativeSegwitPayment.Input(SECOND, 4, 90_000, p.getProperty("script"))),
                p.getProperty("sender"), p.getProperty("recipient"), 150_000, 1_800);
    }

    private static byte[] key(int last) {
        byte[] b = new byte[32];
        b[31] = (byte)last;
        return b;
    }

    private static Properties fixture() throws IOException {
        // Source: bitcoinjs-lib 7.0.1, synthetic previous outputs and seeds.
        Properties p = new Properties();
        try (InputStream in = BitcoinNativeSegwitPaymentTest.class.getResourceAsStream("/bitcoin-p2wpkh-reference.properties")) {
            p.load(in);
        }
        return p;
    }
}
