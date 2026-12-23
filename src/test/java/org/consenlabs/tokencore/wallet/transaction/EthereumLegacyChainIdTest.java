package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.address.EthereumAddressCreator;
import org.consenlabs.tokencore.wallet.keystore.V3Keystore;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.model.Network;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class EthereumLegacyChainIdTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String KEY = "4646464646464646464646464646464646464646464646464646464646464646";
    private static final String MAX = "18446744073709551615";

    @Test
    void matchesEthersAndThePublishedSmallChainReference() throws Exception {
        JsonNode vectors = vectors();
        assertEquals(11, vectors.size());
        byte[] key = NumericUtil.hexToBytes(KEY);
        for (JsonNode vector : vectors) {
            JsonNode input = vector.required("input"), expected = vector.required("expected");
            JsonNode actual = EthereumLegacyInteropDriver.render(MAPPER, input, key);
            assertEquals(expected.required("raw").asText(), actual.required("raw").asText(), input.toString());
            assertEquals(expected.required("hash").asText(), actual.required("hash").asText(), input.toString());
        }
        JsonNode historical = vectors.get(0);
        EthereumTransaction legacy = EthereumLegacyInteropDriver.legacy(historical.required("input"));
        assertEquals(historical.required("expected").required("raw").asText(), legacy.signTransaction(1, key));
        assertArrayEquals(NumericUtil.hexToBytes(KEY), key, "The caller owns the raw key buffer");
    }

    @Test
    void acceptsFullPositiveUint64ButRejectsAmbiguousDecimalBeforeUnlocking() throws Exception {
        assertEquals(BigInteger.ONE, EthereumTransaction.parseChainId("1"));
        assertEquals(new BigInteger("2147483648"), EthereumTransaction.parseChainId("2147483648"));
        assertEquals(new BigInteger(MAX), EthereumTransaction.parseChainId(MAX));
        EthereumTransaction payment = EthereumLegacyInteropDriver.legacy(vectors().get(0).required("input"));
        AtomicInteger unlocks = new AtomicInteger();
        Wallet local = new Wallet(null) {
            @Override public byte[] decryptMainKey(String password) {
                unlocks.incrementAndGet();
                return NumericUtil.hexToBytes(KEY);
            }
        };
        for (String bad : Arrays.asList(null, "", "0", "00", "01", "-1", "+1", " 1", "1 ",
                "1e5", "1.0", "0x1", "９", "18446744073709551616", "11111111111111111111111111")) {
            assertThrows(IllegalArgumentException.class, () -> payment.signTransaction(bad, "", local), String.valueOf(bad));
        }
        assertEquals(0, unlocks.get());
        for (BigInteger bad : Arrays.asList(null, BigInteger.ZERO, BigInteger.ONE.negate(), BigInteger.ONE.shiftLeft(64))) {
            assertThrows(IllegalArgumentException.class, () -> payment.sign(bad, NumericUtil.hexToBytes(KEY)));
        }
        assertThrows(IllegalArgumentException.class, () -> payment.sign(BigInteger.ONE, new byte[31]));
    }

    @Test
    void walletEntryPointSignsTheLargestChainAndUsesAProtectedEncoding() throws Exception {
        JsonNode maxCase = vectors().get(8);
        assertEquals(MAX, maxCase.required("input").required("chainId").asText());
        BigInteger v = new BigInteger(maxCase.required("expected").required("v").asText());
        assertEquals(66, v.bitLength());
        EthereumTransaction payment = EthereumLegacyInteropDriver.legacy(maxCase.required("input"));
        Metadata metadata = new Metadata();
        metadata.setChainType(ChainType.ETHEREUM);
        metadata.setNetwork(Network.MAINNET);
        metadata.setSource(Metadata.FROM_PRIVATE);
        String password = "public-offline-eip155-fixture";
        Wallet local = new Wallet(V3Keystore.create(metadata, password, KEY));
        TxSignResult signed = payment.signTransaction(MAX, password, local);
        assertEquals(maxCase.required("expected").required("raw").asText(), signed.getSignedTx());
        assertEquals(maxCase.required("expected").required("hash").asText(), signed.getTxHash());
        TxSignResult other = payment.signTransaction("1", password, local);
        assertNotEquals(signed.getSignedTx(), other.getSignedTx());
        assertNotEquals(signed.getTxHash(), other.getTxHash());
    }

    @Test
    void walletUnlockBufferIsNotRetained() throws Exception {
        byte[] unlocked = NumericUtil.hexToBytes(KEY);
        Metadata metadata = new Metadata();
        metadata.setChainType(ChainType.ETHEREUM);
        String address = new EthereumAddressCreator().fromPrivateKey(unlocked);
        Wallet sample = new Wallet(null) {
            @Override public Metadata getMetadata() { return metadata; }
            @Override public String getAddress() { return address; }
            @Override public byte[] decryptMainKey(String ignored) { return unlocked; }
        };
        EthereumTransaction payment = EthereumLegacyInteropDriver.legacy(vectors().get(0).required("input"));
        payment.signTransaction("2147483648", "", sample);
        assertArrayEquals(new byte[32], unlocked);
    }

    private static JsonNode vectors() throws Exception {
        try (InputStream file = EthereumLegacyChainIdTest.class.getResourceAsStream("/ethereum-legacy-sdk-vectors.json")) {
            return MAPPER.readTree(file).required("vectors");
        }
    }
}
