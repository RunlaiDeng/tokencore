package io.github.runlaideng.tokencore.cardano;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;
import org.junit.jupiter.api.Test;

import static io.github.runlaideng.tokencore.cardano.CardanoAdaPayment.Network.MAINNET;
import static io.github.runlaideng.tokencore.cardano.CardanoAdaPayment.Network.TESTNET;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class CardanoAdaPaymentTest {
    private static final String FIRST = "55".repeat(32);
    private static final String SECOND = "aa".repeat(32);
    private static final long AMOUNT = 12_000_000;
    private static final long FEE = 180_000;
    private static final long EXPIRY = 179_000_001;

    @Test
    void independentlyMatchesConwayCborTransactionIdAndWitness() throws IOException {
        Properties p = fixture();
        String sender = p.getProperty("sender"), recipient = p.getProperty("recipient");
        byte[] key = seed(31);
        assertEquals(sender, CardanoAdaPayment.enterpriseAddress(TESTNET, key));
        assertEquals(recipient, CardanoAdaPayment.enterpriseAddress(TESTNET, seed(32)));
        List<CardanoAdaPayment.Input> inputs = List.of(
                input(SECOND, 1, 10_000_000, sender), input(FIRST, 4, 7_000_000, sender));
        CardanoAdaPayment.Signed signed = payment(sender, recipient, inputs).sign(TESTNET, key);
        assertEquals(p.getProperty("hex"), signed.getCborHex());
        assertEquals(p.getProperty("id"), signed.getTransactionId());
        assertArrayEquals(seed(31), key);
    }

    @Test
    void rejectsWrongNetworkSignerInputOwnershipAndDuplicateReferences() throws IOException {
        Properties p = fixture();
        String sender = p.getProperty("sender"), recipient = p.getProperty("recipient");
        CardanoAdaPayment.Input u = input(FIRST, 4, 17_000_000, sender);
        CardanoAdaPayment pay = payment(sender, recipient, List.of(u));
        assertThrows(IllegalArgumentException.class, () -> pay.sign(MAINNET, seed(31)));
        assertThrows(IllegalArgumentException.class, () -> pay.sign(TESTNET, seed(32)));
        assertThrows(IllegalArgumentException.class, () -> payment(sender,
                CardanoAdaPayment.enterpriseAddress(MAINNET, seed(32)), List.of(u)));
        assertThrows(IllegalArgumentException.class, () -> payment(sender, recipient, List.of(
                input(FIRST, 4, 17_000_000, recipient))));
        assertThrows(IllegalArgumentException.class, () -> payment(sender, recipient, List.of(u, u)));
        assertThrows(IllegalArgumentException.class, () -> payment(sender, recipient, List.of(
                input(FIRST, 4, AMOUNT + FEE - 1, sender))));
        assertThrows(IllegalArgumentException.class, () -> payment(sender,
                recipient.substring(0, recipient.length() - 1) + "q", List.of(u)));
    }

    private static CardanoAdaPayment payment(String sender, String recipient, List<CardanoAdaPayment.Input> inputs) {
        return new CardanoAdaPayment(TESTNET, inputs, sender, recipient, AMOUNT, FEE, EXPIRY);
    }

    private static CardanoAdaPayment.Input input(String hash, int index, long value, String address) {
        return new CardanoAdaPayment.Input(hash, index, value, address);
    }

    private static byte[] seed(int b) {
        byte[] value = new byte[32];
        Arrays.fill(value, (byte)b);
        return value;
    }

    private static Properties fixture() throws IOException {
        // Source: @emurgo/cardano-serialization-lib-nodejs 17.0.0, synthetic UTXOs and seeds.
        Properties p = new Properties();
        try (InputStream in = CardanoAdaPaymentTest.class.getResourceAsStream("/cardano-payment.properties")) {
            p.load(in);
        }
        return p;
    }
}
