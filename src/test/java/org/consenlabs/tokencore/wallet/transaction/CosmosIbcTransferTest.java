package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;
import java.math.BigInteger;
import java.time.Instant;
import java.util.Base64;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.CosmosAddressCreator;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class CosmosIbcTransferTest {
    private static final String SOURCE = "cosmos-example-7";
    private static final String DESTINATION = "osmo-example-4";
    private static final String SENDER = "cosmos1q6hag67dl53wl99vzg42z8eyzfz2xlkvsrxukv";
    private static final String RECEIVER = "osmo10ht9tyks4vh7p5p904t340cr9nvahy7u0z59sh";
    private static final String DISPLAY_WRONG_PREFIX = "cosmos10ht9tyks4vh7p5p904t340cr9nvahy7u8e84x9";
    private static final BigInteger NONE = BigInteger.ZERO;

    @Test
    void matchesOfficialCosmJsProtobufAndSignedTxRawForThreeTimeoutShapes() throws Exception {
        try (InputStream file = getClass().getResourceAsStream("/cosmos-ics20-cosmjs-vectors.json")) {
            JsonNode fixture = new ObjectMapper().readTree(file);
            assertEquals(3, fixture.get("tests").size());
            for (JsonNode v : fixture.get("tests")) {
                String id = val(v, "id");
                CosmosIbcTransfer.ReviewedRoute route = new CosmosIbcTransfer.ReviewedRoute(
                        val(v, "sourceChainId"), val(v, "sourcePrefix"), val(v, "channel"),
                        val(v, "destinationChainId"), val(v, "destinationPrefix"));
                CosmosIbcTransfer.SourceTransaction fees = new CosmosIbcTransfer.SourceTransaction(
                        number(v, "accountNumber"), number(v, "sequence"), number(v, "gas"), val(v, "feeDenom"),
                        number(v, "fee"), val(v, "transactionMemo"), number(v, "transactionTimeoutHeight"));
                CosmosIbcTransfer transfer = new CosmosIbcTransfer(route, val(v, "sender"), val(v, "receiver"),
                        val(v, "denom"), number(v, "amount"), fixtureTimeout(v), fees);
                assertEquals(val(v, "msgValueBase64"), Base64.getEncoder().encodeToString(transfer.encodeMessage()), id);
                TxSignResult signed = transfer.sign(route, key(2));
                assertEquals(val(v, "signedTxBase64"), signed.getSignedTx(), id);
                assertEquals(val(v, "txHash"), signed.getTxHash(), id);
            }
        }
    }

    @Test
    void rejectsAChangedSourceChannelCounterpartyChainOrReceiverPrefix() {
        CosmosIbcTransfer transfer = transfer(route("channel-14"), RECEIVER, BigInteger.ONE, timeout());
        assertThrows(IllegalArgumentException.class, () -> transfer.sign(route("channel-15"), key(2)));
        assertThrows(IllegalArgumentException.class, () -> transfer.sign(
                new CosmosIbcTransfer.ReviewedRoute(SOURCE, "cosmos", "channel-14", "different-example-4", "osmo"), key(2)));
        assertThrows(IllegalArgumentException.class, () -> transfer.sign(
                new CosmosIbcTransfer.ReviewedRoute("wrong-example-7", "cosmos", "channel-14", DESTINATION, "osmo"), key(2)));
        assertThrows(IllegalArgumentException.class, () -> transfer.sign(
                new CosmosIbcTransfer.ReviewedRoute(SOURCE, "cosmos", "channel-14", DESTINATION, "cosmos"), key(2)));
        assertThrows(IllegalArgumentException.class, () -> transfer.sign(null, key(2)));
        assertThrows(IllegalArgumentException.class,
                () -> transfer(route("channel-14"), DISPLAY_WRONG_PREFIX, BigInteger.ONE, timeout()));
    }

    @Test
    void rejectsNonClassicChannelIdsAndUnsignedOverflows() {
        for (String bad : new String[]{null, "transfer", "channel-01", "08-wasm-0", "channel--1",
                " channel-0", "channel-18446744073709551616", "CHANNEL-0"}) {
            assertThrows(IllegalArgumentException.class, () -> route(bad));
        }
        assertThrows(IllegalArgumentException.class,
                () -> new CosmosIbcTransfer.ReviewedRoute(SOURCE, "cosmos", "channel-0", SOURCE, "cosmos"));
        assertEquals("channel-18446744073709551615", route("channel-18446744073709551615").sourceChannel());
    }

    @Test
    void insistsOnExplicitAbsolutePacketLimitsAndSeparatesSourceTransactionTimeout() {
        assertThrows(IllegalArgumentException.class, () -> CosmosIbcTransfer.Timeout.atTimestampNanos(NONE));
        assertThrows(IllegalArgumentException.class,
                () -> CosmosIbcTransfer.Timeout.atTimestampNanos(BigInteger.ONE.shiftLeft(64)));
        assertThrows(IllegalArgumentException.class, () -> CosmosIbcTransfer.Timeout.atHeight(BigInteger.ONE, NONE));
        assertThrows(IllegalArgumentException.class,
                () -> CosmosIbcTransfer.Timeout.atHeightOrTimestamp(NONE, BigInteger.ONE, NONE));
        assertThrows(IllegalArgumentException.class, () -> CosmosIbcTransfer.Timeout.atInstant(Instant.EPOCH));
        CosmosIbcTransfer.ReviewedRoute route = route("channel-14");
        CosmosIbcTransfer.Timeout atInstant = CosmosIbcTransfer.Timeout.atInstant(Instant.ofEpochSecond(1_912_345_678L, 123_000));
        CosmosIbcTransfer.Timeout atNanos = CosmosIbcTransfer.Timeout.atTimestampNanos(new BigInteger("1912345678000123000"));
        assertArrayEquals(transfer(route, RECEIVER, BigInteger.ONE, atInstant).encodeMessage(),
                transfer(route, RECEIVER, BigInteger.ONE, atNanos).encodeMessage());
        assertThrows(NullPointerException.class, () -> transfer(route, RECEIVER, BigInteger.ONE, null));
    }

    @Test
    void rejectsWrongSignerInvalidScalarsZeroOrOversizedAmount() {
        CosmosIbcTransfer.ReviewedRoute route = route("channel-14");
        CosmosIbcTransfer transfer = transfer(route, RECEIVER, BigInteger.ONE, timeout());
        assertThrows(IllegalArgumentException.class, () -> transfer.sign(route, key(3)));
        assertThrows(IllegalArgumentException.class, () -> transfer.sign(route, key(0)));
        byte[] order = NumericUtil.hexToBytes("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        assertThrows(IllegalArgumentException.class, () -> transfer.sign(route, order));
        assertThrows(IllegalArgumentException.class, () -> new CosmosAddressCreator("cosmos").fromPrivateKey(order));
        assertThrows(IllegalArgumentException.class, () -> transfer.sign(route, new byte[31]));
        assertThrows(IllegalArgumentException.class, () -> transfer(route, RECEIVER, NONE, timeout()));
        assertThrows(IllegalArgumentException.class,
                () -> transfer(route, RECEIVER, BigInteger.ONE.shiftLeft(256), timeout()));
        assertThrows(IllegalArgumentException.class, () -> new CosmosIbcTransfer(route, SENDER, RECEIVER,
                "ibc/noncanonical-trace", BigInteger.ONE, timeout(), CosmosIbcTransfer.SourceTransaction.noMemo(
                        BigInteger.ONE, BigInteger.ONE, BigInteger.valueOf(120000), "uatom", BigInteger.ONE)));
        byte[] callerKey = key(2);
        transfer.sign(route, callerKey);
        assertEquals(2, callerKey[31]);
    }

    @Test
    void registryAdvertisesLocalSigningButNotRpcOrDelivery() {
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED, ChainCapabilities.describe(ChainType.COSMOS)
                .get(ChainCapabilities.Feature.IBC_CLASSIC_TRANSFER));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.COSMOS)
                .get(ChainCapabilities.Feature.RPC_BROADCAST));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.SOLANA)
                .get(ChainCapabilities.Feature.IBC_CLASSIC_TRANSFER));
    }

    private static CosmosIbcTransfer transfer(CosmosIbcTransfer.ReviewedRoute route, String receiver,
            BigInteger amount, CosmosIbcTransfer.Timeout timeout) {
        return new CosmosIbcTransfer(route, SENDER, receiver, "uatom", amount, timeout,
                CosmosIbcTransfer.SourceTransaction.noMemo(BigInteger.ONE, BigInteger.ONE,
                        BigInteger.valueOf(120000), "uatom", BigInteger.valueOf(50)));
    }

    private static CosmosIbcTransfer.ReviewedRoute route(String channel) {
        return new CosmosIbcTransfer.ReviewedRoute(SOURCE, "cosmos", channel, DESTINATION, "osmo");
    }

    private static CosmosIbcTransfer.Timeout timeout() {
        return CosmosIbcTransfer.Timeout.atHeight(BigInteger.valueOf(4), BigInteger.valueOf(99_001));
    }

    private static CosmosIbcTransfer.Timeout fixtureTimeout(JsonNode v) {
        BigInteger revision = number(v, "revisionNumber");
        BigInteger height = number(v, "revisionHeight");
        BigInteger timestamp = number(v, "timeoutTimestamp");
        if (height.signum() == 0) {
            return CosmosIbcTransfer.Timeout.atTimestampNanos(timestamp);
        }
        return timestamp.signum() == 0 ? CosmosIbcTransfer.Timeout.atHeight(revision, height)
                : CosmosIbcTransfer.Timeout.atHeightOrTimestamp(revision, height, timestamp);
    }

    private static BigInteger number(JsonNode node, String key) {
        return new BigInteger(val(node, key));
    }

    private static String val(JsonNode node, String key) {
        return node.get(key).asText();
    }

    private static byte[] key(int last) {
        byte[] key = new byte[32];
        key[31] = (byte) last;
        return key;
    }
}
