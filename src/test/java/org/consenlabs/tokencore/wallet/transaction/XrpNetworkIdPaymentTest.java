package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.consenlabs.tokencore.wallet.address.XrpXAddress;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class XrpNetworkIdPaymentTest {
    private static final String FROM = "rK8ZsqAcfkNoFzJQhApwb8Do4GhJ1nFxiy";
    private static final String TO = "rhCbJaTnphB8wuYDT6ksStRPZ1oNEAw8A9";

    @Test
    void matchesIndependentSdkSignedBytesAndIds() throws Exception {
        try (InputStream fixture = getClass().getResourceAsStream("/xrp-network-id-reference.json")) {
            assertNotNull(fixture);
            JsonNode vectors = new ObjectMapper().readTree(fixture).get("vectors");
            assertEquals(4, vectors.size());
            for (JsonNode vector : vectors) {
                Long tag = vector.get("tag").isNull() ? null : vector.get("tag").longValue();
                TxSignResult signed = payment(TO, vector.get("networkId").longValue(), tag).sign(fixtureSeed());
                assertEquals(vector.get("transaction").asText(), signed.getSignedTx());
                assertEquals(vector.get("transactionId").asText(), signed.getTxHash());
            }
        }
    }

    @Test
    void changingOnlyTheReviewedIdChangesTheSignedTransaction() {
        TxSignResult one = payment(TO, 1025, null).sign(fixtureSeed());
        TxSignResult two = payment(TO, 1026, null).sign(fixtureSeed());
        TxSignResult legacy = new XrpPayment(FROM, TO, 1_234_567, 12, 7, 123456789, null)
                .sign(fixtureSeed());
        assertNotEquals(one.getSignedTx(), two.getSignedTx());
        assertNotEquals(one.getTxHash(), two.getTxHash());
        assertTrue(one.getSignedTx().startsWith("1200002100000401"));
        assertTrue(two.getSignedTx().startsWith("1200002100000402"));
        assertTrue(legacy.getSignedTx().startsWith("1200002280000000"));
    }

    @Test
    void rejectsForbiddenNetworkIdsAndAmbiguousOrInvalidRecipientInputs() {
        for (long id : new long[] {-1, 0, 1, 1024, 0x1_0000_0000L, Long.MAX_VALUE}) {
            assertThrows(IllegalArgumentException.class, () -> payment(TO, id, null));
        }
        String xAddress = XrpXAddress.encode(TO, 0L, XrpXAddress.Network.TEST_NETWORK);
        assertThrows(IllegalArgumentException.class, () -> payment(xAddress, 1025, 0L));
        assertThrows(IllegalArgumentException.class, () -> payment(FROM, 1025, null));
        assertThrows(IllegalArgumentException.class, () -> payment(TO, 1025, -1L));
        assertThrows(IllegalArgumentException.class, () -> payment(TO, 1025, null).sign(new byte[32]));
        assertThrows(IllegalArgumentException.class,
                () -> XrpPayment.forNetworkId(FROM, TO, 1025, 1, 12, 7, 0, null));
    }

    @Test
    void advertisesOnlyLocalXrpNetworkIdSigning() {
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED,
                ChainCapabilities.describe(ChainType.XRP).get(ChainCapabilities.Feature.XRP_NETWORK_ID_PAYMENT));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED,
                ChainCapabilities.describe(ChainType.ETHEREUM).get(ChainCapabilities.Feature.XRP_NETWORK_ID_PAYMENT));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED,
                ChainCapabilities.describe(ChainType.XRP).get(ChainCapabilities.Feature.RPC_BROADCAST));
    }

    private static XrpPayment payment(String destination, long networkId, Long tag) {
        return XrpPayment.forNetworkId(FROM, destination, networkId, 1_234_567, 12, 7, 123456789, tag);
    }

    private static byte[] fixtureSeed() {
        byte[] seed = new byte[32];
        Arrays.fill(seed, (byte) 1);
        return seed;
    }
}
