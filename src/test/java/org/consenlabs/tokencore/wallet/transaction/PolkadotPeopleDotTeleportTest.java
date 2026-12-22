package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Arrays;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.PolkadotSs58AddressCreator;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PolkadotPeopleDotTeleportTest {
    @Test
    void matchesPolkadotSdkCallPayloadAndSignedV4ForSeparateAndSameAccount() throws Exception {
        // Polkadot JS SDK 17.0.2 + Keyring 14.0.3, actual V15 source metadata,
        // two synthetic checkpoints and two publicly known test keys. Never fund them.
        JsonNode oracle = oracle();
        assertEquals(2, oracle.path("vectors").size());
        for (JsonNode v : oracle.path("vectors")) {
            PolkadotPeopleDotTeleport teleport = vector(oracle, v, text(v, "recipient"),
                    v.path("refTime").asLong(), v.path("proofSize").asLong(), v.path("nonce").asLong());
            assertEquals(text(v, "call"), "0x" + NumericUtil.bytesToHex(teleport.encodeCall()));
            assertEquals(text(v, "signingPayload"), "0x" + NumericUtil.bytesToHex(teleport.encodeSigningPayload()));
            byte[] seed = seed(39);
            TxSignResult signed = teleport.sign(seed);
            assertEquals(text(v, "extrinsic"), signed.getSignedTx());
            assertEquals(text(v, "extrinsicHash"), signed.getTxHash());
            assertEquals(v.path("height").asLong() + 64, teleport.getExpiryBlock());
            assertArrayEquals(seed(39), seed);
            byte[] detachedCall = teleport.encodeCall();
            Arrays.fill(detachedCall, (byte) 0);
            assertEquals(text(v, "extrinsicHash"), teleport.sign(seed).getTxHash());
        }
    }

    @Test
    void onlyAcceptsExactPeerIdentityAndMetadataAlongsideThePinnedSource() throws Exception {
        JsonNode oracle = oracle();
        PolkadotAssetHubTransfer.RuntimePin source = source(oracle);
        String genesis = text(oracle, "destinationGenesis"), metadata = metadata(oracle);
        assertThrows(IllegalArgumentException.class, () -> profile(source, "statemint", 2007002, 0, genesis, metadata));
        assertThrows(IllegalArgumentException.class, () -> profile(source, "people-polkadot", 2007003, 0, genesis, metadata));
        assertThrows(IllegalArgumentException.class, () -> profile(source, "people-polkadot", 2007002, 1, genesis, metadata));
        assertThrows(IllegalArgumentException.class, () -> profile(source, "people-polkadot", 2007002, 0,
                text(oracle, "sourceGenesis"), metadata));
        assertThrows(IllegalArgumentException.class, () -> profile(source, "people-polkadot", 2007002, 0,
                genesis, text(oracle, "sourceMetaHash")));
        assertThrows(NullPointerException.class, () -> profile(null, "people-polkadot", 2007002, 0, genesis, metadata));
    }

    @Test
    void rejectsUnboundedWeightBadRecipientOrCheckpointWrongKeyAndInvalidAmounts() throws Exception {
        JsonNode oracle = oracle(), v = oracle.path("vectors").get(0);
        String recipient = text(v, "recipient"), sender = text(v, "sender");
        long refTime = v.path("refTime").asLong(), proofSize = v.path("proofSize").asLong(), nonce = v.path("nonce").asLong();
        assertThrows(IllegalArgumentException.class, () -> vector(oracle, v, recipient, 0, proofSize, nonce));
        assertThrows(IllegalArgumentException.class, () -> vector(oracle, v, recipient, refTime, 0, nonce));
        assertThrows(IllegalArgumentException.class, () -> vector(oracle, v, recipient, 285_580_999L, proofSize, nonce));
        assertThrows(IllegalArgumentException.class, () -> vector(oracle, v, recipient, refTime, 7_185L, nonce));
        assertEquals(text(v, "extrinsicHash"), vector(oracle, v, recipient, refTime, proofSize, nonce).sign(seed(39)).getTxHash());
        assertThrows(IllegalArgumentException.class, () -> vector(oracle, v, recipient, 2_000_000_000_001L, proofSize, nonce));
        assertThrows(IllegalArgumentException.class, () -> vector(oracle, v, recipient, refTime, 10_485_761L, nonce));
        assertThrows(IllegalArgumentException.class, () -> vector(oracle, v, recipient, refTime, proofSize, 0x1_0000_0000L));
        assertThrows(IllegalArgumentException.class, () -> vector(oracle, v, recipient + " ", refTime, proofSize, nonce));
        assertThrows(IllegalArgumentException.class, () -> vector(oracle, v,
                PolkadotSs58AddressCreator.fromAccountId(new byte[32]), refTime, proofSize, nonce));
        PolkadotPeopleDotTeleport.RoutePin route = route(oracle);
        long height = v.path("height").asLong();
        assertThrows(IllegalArgumentException.class, () -> new PolkadotPeopleDotTeleport(route, sender, recipient,
                BigInteger.ZERO, refTime, proofSize, nonce, BigInteger.ZERO, height, text(v, "checkpoint")));
        assertThrows(IllegalArgumentException.class, () -> new PolkadotPeopleDotTeleport(route, sender, recipient,
                BigInteger.ONE.shiftLeft(128), refTime, proofSize, nonce, BigInteger.ZERO, height, text(v, "checkpoint")));
        assertThrows(IllegalArgumentException.class, () -> new PolkadotPeopleDotTeleport(route, sender, recipient,
                BigInteger.ONE, refTime, proofSize, nonce, BigInteger.ZERO, height, text(oracle, "sourceGenesis")));
        PolkadotPeopleDotTeleport good = vector(oracle, v, recipient, refTime, proofSize, nonce);
        assertThrows(IllegalArgumentException.class, () -> good.sign(seed(40)));
        assertThrows(IllegalArgumentException.class, () -> good.sign(new byte[31]));
        assertNotEquals(text(v, "extrinsicHash"), vector(oracle, v, recipient, refTime + 1, proofSize, nonce).sign(seed(39)).getTxHash());
        assertNotEquals(text(v, "extrinsicHash"), vector(oracle, v, sender, refTime, proofSize, nonce).sign(seed(39)).getTxHash());
    }

    @Test
    void advertisesOnlyLocalSigningOnTheSourceChainWithoutBroadcast() {
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED, ChainCapabilities.describe(ChainType.POLKADOT_ASSET_HUB)
                .get(ChainCapabilities.Feature.XCM_PEOPLE_DOT_TELEPORT_SIGNING));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.POLKADOT_ASSET_HUB)
                .get(ChainCapabilities.Feature.RPC_BROADCAST));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.COSMOS)
                .get(ChainCapabilities.Feature.XCM_PEOPLE_DOT_TELEPORT_SIGNING));
    }

    private static PolkadotPeopleDotTeleport vector(JsonNode oracle, JsonNode v, String recipient,
            long refTime, long proofSize, long nonce) {
        return new PolkadotPeopleDotTeleport(route(oracle), text(v, "sender"), recipient,
                new BigInteger(text(v, "amount")), refTime, proofSize, nonce, new BigInteger(text(v, "tip")),
                v.path("height").asLong(), text(v, "checkpoint"));
    }

    private static PolkadotAssetHubTransfer.RuntimePin source(JsonNode oracle) {
        return PolkadotAssetHubTransfer.RuntimePin.verifyObserved("statemint", 2007002, 15,
                text(oracle, "sourceGenesis"), text(oracle, "sourceMetaHash"));
    }

    private static PolkadotPeopleDotTeleport.RoutePin route(JsonNode oracle) {
        return profile(source(oracle), "people-polkadot", 2007002, 0, text(oracle, "destinationGenesis"), metadata(oracle));
    }

    private static PolkadotPeopleDotTeleport.RoutePin profile(PolkadotAssetHubTransfer.RuntimePin source,
            String name, long specVersion, long txVersion, String genesis, String sha256) {
        return PolkadotPeopleDotTeleport.RoutePin.verifyObserved(source, name, specVersion, txVersion, genesis, sha256);
    }

    private static String metadata(JsonNode oracle) { return "0x" + text(oracle, "destinationMetadataSha"); }

    private static String text(JsonNode node, String name) { return node.required(name).asText(); }

    private static byte[] seed(int value) {
        byte[] seed = new byte[32];
        Arrays.fill(seed, (byte) value);
        return seed;
    }

    private static JsonNode oracle() throws Exception {
        try (InputStream in = PolkadotPeopleDotTeleportTest.class.getResourceAsStream("/polkadot-xcm-sdk-vectors.json")) {
            return new ObjectMapper().readTree(in);
        }
    }
}
