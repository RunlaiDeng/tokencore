package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Base64;
import org.consenlabs.tokencore.wallet.address.SolanaAddressCreator;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

class SolanaAtomicTokenPaymentTest {
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final String SYS = "11111111111111111111111111111111";

    @Test
    void matchesIndependentRustSdkBytesForBothProgramsAndMessageFormats() throws Exception {
        JsonNode vectors = vectors();
        assertEquals(4, vectors.size());
        for (JsonNode v : vectors) {
            JsonNode input = v.required("input");
            SolanaAtomicTokenPayment payment = SolanaAtomicSvmDriver.payment(input);
            assertEquals(input.required("sourceSnapshot").required("address").asText(), payment.sourceTokenAccount());
            assertEquals(v.required("expected"), SolanaAtomicSvmDriver.render(MAPPER, input));
            byte[] detached = payment.encodeUnsigned();
            Arrays.fill(detached, (byte) 0);
            assertEquals(v.required("expected"), SolanaAtomicSvmDriver.render(MAPPER, input));
            assertThrows(IllegalArgumentException.class, () -> payment.sign(new byte[32]));
            assertThrows(IllegalArgumentException.class, () -> payment.sign(new byte[31]));
        }
    }

    @Test
    void rejectsWrongOwnerProgramAtaAddressMintDecimalsAuthorityExecutableAndFunds() throws Exception {
        ObjectNode input = input(0);
        reject(input, copy -> copy.put("decimals", 5));
        reject(input, copy -> copy.put("amount", "1001"));
        reject(input, copy -> copy.put("amount", "0"));
        reject(input, copy -> copy.put("amount", "18446744073709551616"));
        reject(input, copy -> copy.put("blockhash", SYS));
        reject(input, copy -> copy.put("recipient", SYS));
        reject(input, copy -> copy.put("recipient", copy.required("payer").asText()));
        reject(input, copy -> copy.put("recipient", copy.required("sourceSnapshot").required("address").asText()));
        reject(input, copy -> copy.put("program", "TOKEN_2022_NO_EXTRA_ACCOUNTS"));
        reject(input, copy -> ((ObjectNode) copy.required("mintSnapshot")).put("owner", SYS));
        reject(input, copy -> ((ObjectNode) copy.required("sourceSnapshot")).put("owner", SYS));
        reject(input, copy -> ((ObjectNode) copy.required("sourceSnapshot")).put("executable", true));
        reject(input, copy -> ((ObjectNode) copy.required("sourceSnapshot")).put("address", copy.required("payer").asText()));
        reject(input, copy -> editData(copy, "sourceSnapshot", data -> data[0] ^= 1));
        reject(input, copy -> editData(copy, "sourceSnapshot", data -> data[32] ^= 1));
        reject(input, copy -> editData(copy, "sourceSnapshot", data -> data[108] = 2));
        reject(input, copy -> editData(copy, "sourceSnapshot", data -> data[109] = 1));
        reject(input, copy -> editData(copy, "mintSnapshot", data -> data[45] = 0));
    }

    @Test
    void allowsOnlyThePreciselyReviewedToken2022ImmutableOwnerAccountProfile() throws Exception {
        ObjectNode input = input(1);
        assertFalse(input.required("sourceSnapshot").required("data").asText().isEmpty());
        reject(input, copy -> editData(copy, "sourceSnapshot", data -> data[165] = 1));
        reject(input, copy -> editData(copy, "sourceSnapshot", data -> data[166] = 8));
        reject(input, copy -> editData(copy, "sourceSnapshot", data -> data[168] = 1));
        reject(input, copy -> resizeData(copy, "sourceSnapshot", 171));
        reject(input, copy -> resizeData(copy, "sourceSnapshot", 165));
        reject(input, copy -> resizeData(copy, "mintSnapshot", 83));
        reject(input, copy -> resizeData(copy, "mintSnapshot", 200));
    }

    @Test
    void existingRecipientMustMatchTheSameMintProgramAndOwner() throws Exception {
        for (JsonNode v : vectors()) {
            ObjectNode input = v.required("input").deepCopy();
            ObjectNode existing = input.required("sourceSnapshot").deepCopy();
            existing.put("address", v.required("expected").required("recipientAta").asText());
            byte[] raw = Base64.getDecoder().decode(existing.required("data").asText());
            System.arraycopy(SolanaAddressCreator.decodeAddress(input.required("recipient").asText()), 0, raw, 32, 32);
            existing.put("data", Base64.getEncoder().encodeToString(raw));
            input.set("destinationSnapshot", existing);
            assertEquals(v.required("expected"), SolanaAtomicSvmDriver.render(MAPPER, input));
            reject(input, copy -> editData(copy, "destinationSnapshot", data -> data[0] ^= 1));
            reject(input, copy -> editData(copy, "destinationSnapshot", data -> data[32] ^= 1));
            reject(input, copy -> editData(copy, "destinationSnapshot", data -> data[108] = 2));
            reject(input, copy -> ((ObjectNode) copy.required("destinationSnapshot")).put("owner", SYS));
            reject(input, copy -> ((ObjectNode) copy.required("destinationSnapshot")).put("address", copy.required("payer").asText()));
        }
    }

    @Test
    void advertisesAtomicLocalSigningButDoesNotClaimBroadcast() {
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED, ChainCapabilities.describe(ChainType.SOLANA)
                .get(ChainCapabilities.Feature.ATOMIC_TOKEN_ACCOUNT_PAYMENT));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.SOLANA)
                .get(ChainCapabilities.Feature.RPC_BROADCAST));
    }

    private static JsonNode vectors() throws Exception {
        try (InputStream in = SolanaAtomicTokenPaymentTest.class.getResourceAsStream("/solana-atomic-sdk-vectors.json")) {
            return MAPPER.readTree(in).required("vectors");
        }
    }

    private static ObjectNode input(int index) throws Exception { return vectors().get(index).required("input").deepCopy(); }

    private static void reject(ObjectNode input, java.util.function.Consumer<ObjectNode> mutate) {
        ObjectNode copy = input.deepCopy();
        mutate.accept(copy);
        assertThrows(IllegalArgumentException.class, () -> SolanaAtomicSvmDriver.payment(copy));
    }

    private static void editData(ObjectNode input, String field, java.util.function.Consumer<byte[]> mutate) {
        ObjectNode account = (ObjectNode) input.required(field);
        byte[] data = Base64.getDecoder().decode(account.required("data").asText());
        mutate.accept(data);
        account.put("data", Base64.getEncoder().encodeToString(data));
    }

    private static void resizeData(ObjectNode input, String field, int size) {
        ObjectNode account = (ObjectNode) input.required(field);
        byte[] data = Base64.getDecoder().decode(account.required("data").asText());
        account.put("data", Base64.getEncoder().encodeToString(Arrays.copyOf(data, size)));
    }
}
