package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Base64;
import java.util.function.Consumer;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SolanaAtomicToken2022FeePaymentTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void matchesRustSdkForLegacyAndV0WithBothFeeSchedules() throws Exception {
        JsonNode vectors = vectors();
        assertEquals(4, vectors.size());
        for (JsonNode v : vectors) {
            assertEquals(v.required("expected"), SolanaAtomicSvmDriver.render(MAPPER, v.required("input")));
        }
    }

    @Test
    void quotesCeilingCapEpochBoundaryAndUnsignedAmountWithoutOverflow() throws Exception {
        ObjectNode original = input(0);
        SolanaAtomicTokenPayment.TransferFeeQuote old = fee(original);
        assertEquals(BigInteger.valueOf(251), old.grossAmount());
        assertEquals(BigInteger.ONE, old.expectedFee());
        assertEquals(BigInteger.valueOf(250), old.netAmount());
        assertEquals(25, old.feeBasisPoints());
        ObjectNode edge = original.deepCopy();
        edge.put("observedEpoch", "1");
        assertEquals(BigInteger.ONE, fee(edge).expectedFee());
        edge.put("observedEpoch", "2");
        SolanaAtomicTokenPayment.TransferFeeQuote newer = fee(edge);
        assertEquals(BigInteger.valueOf(7), newer.expectedFee());
        assertEquals(BigInteger.valueOf(244), newer.netAmount());
        assertEquals(BigInteger.valueOf(2), newer.feeScheduleStartEpoch());
        edge.put("amount", "18446744073709551615");
        assertEquals(BigInteger.valueOf(7), fee(edge).expectedFee());
        assertEquals(new BigInteger("18446744073709551608"), fee(edge).netAmount());
        edge.put("amount", "18446744073709551616");
        assertThrows(IllegalArgumentException.class, () -> fee(edge));
        assertThrows(IllegalArgumentException.class, () -> fee(original.deepCopy().put("amount", "1")));
        assertThrows(IllegalArgumentException.class, () -> fee(original.deepCopy().put("observedEpoch", "-1")));
        assertThrows(IllegalArgumentException.class, () -> fee(original.deepCopy().put("observedEpoch", "18446744073709551616")));
        ObjectNode feeFree = original.deepCopy();
        change(feeFree, "mintSnapshot", data -> { data[258] = 0; data[259] = 0; });
        assertEquals(BigInteger.ZERO, fee(feeFree).expectedFee());
        assertNotEquals(0, SolanaAtomicSvmDriver.payment(feeFree).encodeUnsigned().length);
    }

    @Test
    void rejectsAdditionalOrUnknownExtensionsAndAnUnreviewedFeeChange() throws Exception {
        ObjectNode original = input(0);
        rejected(original, i -> change(i, "mintSnapshot", data -> data[166] = 14)); // mint TransferHook
        rejected(original, i -> resize(i, "mintSnapshot", 277));
        rejected(original, i -> resize(i, "mintSnapshot", 279));
        rejected(original, i -> change(i, "mintSnapshot", data -> data[165] = 2));
        rejected(original, i -> change(i, "mintSnapshot", data -> data[168] = 107));
        rejected(original, i -> change(i, "mintSnapshot", data -> data[82] = 1));
        rejected(original, i -> change(i, "mintSnapshot", data -> data[277] = (byte) 0xff));
        rejected(original, i -> change(i, "mintSnapshot", data -> { data[258] = 0x11; data[259] = 0x27; }));
        rejected(original, i -> change(i, "mintSnapshot", data -> data[242] = 3));
        rejected(original, i -> change(i, "mintSnapshot", data -> data[242] = 1));
        rejected(original, i -> change(i, "sourceSnapshot", data -> data[166] = 9));
        rejected(original, i -> change(i, "sourceSnapshot", data -> data[168] = 15));
        rejected(original, i -> resize(i, "sourceSnapshot", 183));
        rejected(original, i -> change(i, "sourceSnapshot", data -> data[32] ^= 1));
        rejected(original, i -> change(i, "sourceSnapshot", data -> data[0] ^= 1));
        rejected(original, i -> change(i, "sourceSnapshot", data -> data[108] = 2));
        rejected(original, i -> i.remove("observedEpoch")); // ordinary Token-2022 must not silently sign
        SolanaAtomicTokenPayment.TransferFeeQuote reviewed = fee(original);
        ObjectNode modified = original.deepCopy();
        change(modified, "mintSnapshot", data -> data[258] = 100);
        assertNotEquals(reviewed.expectedFee(), fee(modified).expectedFee());
        assertThrows(IllegalArgumentException.class, () -> SolanaAtomicSvmDriver.againstQuote(modified, reviewed));
    }

    @Test
    void reportsOnlyAnOfflineSolanaCapability() {
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED, ChainCapabilities.describe(ChainType.SOLANA)
                .get(ChainCapabilities.Feature.ATOMIC_TOKEN_2022_FEE_PAYMENT));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.SOLANA)
                .get(ChainCapabilities.Feature.RPC_BROADCAST));
    }

    private static SolanaAtomicTokenPayment.TransferFeeQuote fee(ObjectNode input) {
        return SolanaAtomicTokenPayment.quoteToken2022TransferFee(input.required("mint").asText(),
                new BigInteger(input.required("amount").asText()), input.required("decimals").intValue(),
                new BigInteger(input.required("observedEpoch").asText()),
                SolanaAtomicSvmDriver.snapshot(input.required("mintSnapshot")));
    }

    private static void rejected(ObjectNode original, Consumer<ObjectNode> patch) {
        ObjectNode input = original.deepCopy();
        patch.accept(input);
        assertThrows(IllegalArgumentException.class, () -> SolanaAtomicSvmDriver.payment(input));
    }

    private static void change(ObjectNode input, String key, Consumer<byte[]> patch) {
        ObjectNode account = (ObjectNode) input.required(key);
        byte[] data = Base64.getDecoder().decode(account.required("data").asText());
        patch.accept(data);
        account.put("data", Base64.getEncoder().encodeToString(data));
    }

    private static void resize(ObjectNode input, String key, int size) {
        ObjectNode account = (ObjectNode) input.required(key);
        byte[] data = Base64.getDecoder().decode(account.required("data").asText());
        account.put("data", Base64.getEncoder().encodeToString(Arrays.copyOf(data, size)));
    }

    private static JsonNode vectors() throws Exception {
        try (InputStream in = SolanaAtomicToken2022FeePaymentTest.class.getResourceAsStream("/solana-atomic-fee-sdk-vectors.json")) {
            return MAPPER.readTree(in).required("vectors");
        }
    }

    private static ObjectNode input(int i) throws Exception { return vectors().get(i).required("input").deepCopy(); }
}
