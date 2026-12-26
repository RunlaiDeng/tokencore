package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Locale;
import org.consenlabs.tokencore.wallet.address.StellarAddressCreator;
import org.consenlabs.tokencore.wallet.address.StellarMuxedAddress;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.junit.jupiter.api.Test;

import static org.consenlabs.tokencore.wallet.transaction.StellarPayment.Network.PUBLIC;
import static org.consenlabs.tokencore.wallet.transaction.StellarPayment.Network.TESTNET;
import static org.junit.jupiter.api.Assertions.*;

class StellarAccountCreationTest {
    private static final String PAYER = address(41);
    private static final String RECIPIENT = address(42);
    private static final long RESERVE = 5_000_000;
    private static final long EXPIRES = 1_900_000_000;

    @Test
    void signsTheExactOfficialSdkCreateAccountEnvelopes() throws IOException {
        try (InputStream in = StellarAccountCreationTest.class
                .getResourceAsStream("/stellar-create-account-reference.json")) {
            assertNotNull(in);
            JsonNode rows = new ObjectMapper().readTree(in);
            assertEquals(3, rows.size());
            for (JsonNode row : rows) {
                String tag = row.path("label").asText();
                assertEquals(PAYER, row.path("sender").asText(), tag);
                assertEquals(RECIPIENT, row.path("recipient").asText(), tag);
                StellarPayment.Network network = StellarPayment.Network.valueOf(row.path("network").asText());
                long units = amount(row, "units"), sequence = amount(row, "sequence");
                long fee = amount(row, "fee"), expires = amount(row, "expires");
                byte[] publicSeed = seed(41);
                StellarPayment.Signed actual = new StellarAccountCreation(network, PAYER, RECIPIENT,
                        units, amount(row, "reserve"), sequence, fee, expires).sign(network, publicSeed);
                assertEquals(row.path("xdr").asText(), actual.getEnvelopeXdrBase64(), tag);
                assertEquals(row.path("hash").asText(), actual.getTransactionHashHex(), tag);
                assertArrayEquals(seed(41), publicSeed, tag);
                assertNotEquals(new StellarPayment(network, PAYER, RECIPIENT, units, sequence, fee, expires, null)
                        .sign(network, publicSeed).getTransactionHashHex(), actual.getTransactionHashHex(), tag);
            }
        }
    }

    @Test
    void rejectsNonGAddressesAndSelfCreation() {
        String muxedSender = StellarMuxedAddress.of(PAYER, BigInteger.ZERO).getAddress();
        String muxedReceiver = StellarMuxedAddress.of(RECIPIENT, BigInteger.ZERO).getAddress();
        char original = RECIPIENT.charAt(RECIPIENT.length() - 1);
        String badChecksum = RECIPIENT.substring(0, RECIPIENT.length() - 1) + (original == 'A' ? 'B' : 'A');
        for (String bad : new String[]{null, PAYER, muxedReceiver, "C" + RECIPIENT.substring(1),
                RECIPIENT.toLowerCase(Locale.ROOT), badChecksum}) {
            assertThrows(IllegalArgumentException.class, () -> new StellarAccountCreation(
                    TESTNET, PAYER, bad, 2 * RESERVE, RESERVE, 1, 100, EXPIRES));
        }
        assertThrows(IllegalArgumentException.class, () -> new StellarAccountCreation(
                TESTNET, muxedSender, RECIPIENT, 2 * RESERVE, RESERVE, 1, 100, EXPIRES));
    }

    @Test
    void enforcesDoubleReserveAndTheNonNegativeAmountFeeSum() {
        for (long reserve : new long[]{-1, 0, 0x1_0000_0000L, Long.MAX_VALUE}) {
            assertThrows(IllegalArgumentException.class, () -> draft(2 * RESERVE, reserve, 1, 100, EXPIRES));
        }
        for (long amount : new long[]{Long.MIN_VALUE, -1, 0, 2 * RESERVE - 1, Long.MAX_VALUE}) {
            assertThrows(IllegalArgumentException.class, () -> draft(amount, RESERVE, 1, 100, EXPIRES));
        }
        assertDoesNotThrow(() -> draft(Long.MAX_VALUE - 100, RESERVE, 1, 100, EXPIRES)
                .sign(TESTNET, seed(41)));
        assertThrows(IllegalArgumentException.class, () -> draft(2 * RESERVE, RESERVE, 0, 100, EXPIRES));
        assertThrows(IllegalArgumentException.class, () -> draft(2 * RESERVE, RESERVE, 1, 99, EXPIRES));
        assertThrows(IllegalArgumentException.class, () -> draft(2 * RESERVE, RESERVE, 1, 0x1_0000_0000L, EXPIRES));
        assertThrows(IllegalArgumentException.class, () -> draft(2 * RESERVE, RESERVE, 1, 100, 0));
    }

    @Test
    void rejectsWrongNetworkKeyAndLengthsAndOnlyReportsOfflineStellarCapability() {
        StellarAccountCreation creation = draft(2 * RESERVE, RESERVE, 1, 100, EXPIRES);
        assertThrows(IllegalArgumentException.class, () -> creation.sign(PUBLIC, seed(41)));
        assertThrows(IllegalArgumentException.class, () -> creation.sign(TESTNET, seed(42)));
        for (byte[] bad : new byte[][] {null, new byte[31], new byte[33]}) {
            assertThrows(IllegalArgumentException.class, () -> creation.sign(TESTNET, bad));
        }
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED, ChainCapabilities.describe(ChainType.STELLAR)
                .get(ChainCapabilities.Feature.STELLAR_ACCOUNT_CREATION));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.XRP)
                .get(ChainCapabilities.Feature.STELLAR_ACCOUNT_CREATION));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.STELLAR)
                .get(ChainCapabilities.Feature.RPC_BROADCAST));
    }

    private static StellarAccountCreation draft(long amount, long reserve, long sequence, long fee, long expiry) {
        return new StellarAccountCreation(TESTNET, PAYER, RECIPIENT, amount, reserve, sequence, fee, expiry);
    }

    private static long amount(JsonNode row, String key) { return Long.parseLong(row.path(key).asText()); }

    private static String address(int value) { return new StellarAddressCreator().fromPrivateKey(seed(value)); }

    private static byte[] seed(int value) {
        byte[] bytes = new byte[32];
        Arrays.fill(bytes, (byte) value);
        return bytes;
    }
}
