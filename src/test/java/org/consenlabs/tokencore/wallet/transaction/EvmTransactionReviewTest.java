package org.consenlabs.tokencore.wallet.transaction;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import org.consenlabs.tokencore.wallet.address.EvmAddress;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class EvmTransactionReviewTest {
    private static final String FROM = "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF";
    private static final String TO = "0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB";
    private static final String RECIPIENT = "0xCdCDCdCdcdcdcdCdcDcDCdcDcDCdCdcdCdcDCDcD";
    private static final String ZERO = "0x0000000000000000000000000000000000000000";
    private static final String BAD_CASE = RECIPIENT.replaceFirst("C", "c");
    private static final BigInteger MAX = BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE);
    private static final String RECEIVER_WORD = address(RECIPIENT);
    private static final String OWNER_WORD = address(FROM);

    @Test
    void eip55NormalizesUncheckedCaseAndValidatesMixedInput() {
        String example = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
        assertEquals(example, EvmAddress.toChecksum(example));
        assertEquals(example, EvmAddress.toChecksum(example.toLowerCase(Locale.ROOT)));
        assertEquals(example, EvmAddress.toChecksum("0x" + example.substring(2).toUpperCase(Locale.ROOT)));
        assertEquals(ZERO, EvmAddress.toChecksum(ZERO));
        for (String invalid : Arrays.asList(null, BAD_CASE, "0X" + example.substring(2),
                example.substring(2), " " + example, example + " ", example.replace('5', '５'))) {
            assertThrows(IllegalArgumentException.class, () -> EvmAddress.toChecksum(invalid));
        }
    }

    @Test
    void immutableNativePreviewUsesCapsWithoutAddingTipTwice() {
        Map<String, String> in = fields("0x");
        in.put("valueWei", "1000000000000000001");
        in.put("to", TO.toLowerCase(Locale.ROOT));
        Map<String, String> out = EvmTransactionReview.review(in);
        in.clear();
        assertEquals("NATIVE_TRANSFER", out.get("kind"));
        assertEquals("0x", out.get("selector"));
        assertEquals("0", out.get("dataBytes"));
        assertEquals("0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", out.get("dataHash"));
        assertEquals(TO, out.get("recipient"));
        assertEquals("EIP1559", out.get("feeModel"));
        assertEquals("210000000000000", out.get("maxExecutionFeeWei"));
        assertEquals("1000210000000000001", out.get("maxTotalWei"));
        assertEquals("", out.get("warnings"));
        assertFalse(out.containsKey("gasPriceWei"));
        assertThrows(UnsupportedOperationException.class, () -> out.put("to", FROM));
        assertThrows(UnsupportedOperationException.class, () -> out.entrySet().iterator().next().setValue("changed"));
    }

    @Test
    void legacyAndType2RespectExactIntegerBoundaries() {
        Map<String, String> in = fields("0x");
        in.remove("maxFeePerGasWei");
        in.remove("maxPriorityFeePerGasWei");
        in.put("gasPriceWei", "2");
        String uint64 = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE).toString();
        in.put("gasLimit", uint64);
        in.put("chainId", uint64);
        in.put("expectedChainId", uint64);
        Map<String, String> out = EvmTransactionReview.review(in);
        assertEquals("LEGACY", out.get("feeModel"));
        assertEquals("36893488147419103230", out.get("maxExecutionFeeWei"));
        assertFalse(out.containsKey("maxFeePerGasWei"));
        in.put("chainId", MAX.toString());
        in.put("expectedChainId", MAX.toString());
        reject(in);
        in.remove("gasPriceWei");
        in.put("maxFeePerGasWei", "0");
        in.put("maxPriorityFeePerGasWei", "0");
        in.put("gasLimit", "1");
        in.put("valueWei", MAX.toString());
        out = EvmTransactionReview.review(in);
        assertEquals(MAX.toString(), out.get("maxTotalWei"));
        has(out, "ZERO_FEE_CAP", "BELOW_BASE_GAS");
        in.put("maxFeePerGasWei", "1");
        reject(in);
    }

    @Test
    void existingErc20BuilderReviewsTheActualTypedSigningPayload() {
        // ethers 6.18.0 Transaction.from(0x + tx from erc20-reference.properties).unsignedHash
        BigInteger chain = BigInteger.valueOf(84532);
        BigInteger amount = new BigInteger("9876543210123456789012345678901234567890");
        Eip1559Transaction tx = Erc20Transfer.build(chain, BigInteger.valueOf(11), BigInteger.valueOf(1000000000),
                BigInteger.valueOf(15000000000L), BigInteger.valueOf(66555), TO, RECIPIENT, amount);
        Map<String, String> out = tx.review(chain, FROM);
        assertEquals("0xa8870af8e861a1657075573c0012c0246e4a87133e12ccee9db8b2821a23263d", out.get("signingHash"));
        assertEquals("0xb683f0aebd90da19576ba0b04b4cfcbdd766a73f6bb6ce48d5d35308cbdf0cdc", out.get("dataHash"));
        assertEquals("11", out.get("nonce"));
        assertEquals("TRANSFER", out.get("kind"));
        assertEquals("0xa9059cbb", out.get("selector"));
        assertEquals(TO, out.get("to"));
        assertEquals(RECIPIENT, out.get("recipient"));
        assertEquals(amount.toString(), out.get("amount"));
        assertEquals("UNVERIFIED_CONTRACT", out.get("warnings"));
        assertThrows(IllegalArgumentException.class, () -> tx.review(BigInteger.ONE, FROM));
        assertThrows(UnsupportedOperationException.class, out::clear);
    }

    @Test
    void builderRefusesToHideUnsupportedFieldsOrInvalidOriginalAddressCase() {
        Eip1559Transaction.AccessListEntry entry = new Eip1559Transaction.AccessListEntry(TO, Collections.emptyList());
        for (String target : new String[] {null, BAD_CASE, TO}) {
            Eip1559Transaction tx = new Eip1559Transaction(BigInteger.ONE, BigInteger.ONE, BigInteger.ONE,
                    BigInteger.ONE, BigInteger.valueOf(60000), target, BigInteger.ZERO, "0x",
                    TO.equals(target) ? Collections.singletonList(entry) : Collections.emptyList());
            assertThrows(IllegalArgumentException.class, () -> tx.review(BigInteger.ONE, FROM));
        }
    }

    @Test
    void exposesSharedSelectorsWithoutInferringTokenClassOrRevocation() {
        Map<String, String> out = call("0x095EA7B3" + RECEIVER_WORD + word(MAX));
        assertEquals("APPROVE", out.get("kind"));
        assertEquals(MAX.toString(), out.get("amountOrTokenId"));
        assertFalse(out.containsKey("amount"));
        assertEquals(RECIPIENT, out.get("spender"));
        has(out, "APPROVAL", "UNLIMITED_APPROVAL", "AMBIGUOUS_ASSET");
        out = call("0x095ea7b3" + RECEIVER_WORD + word(0));
        has(out, "APPROVAL", "AMBIGUOUS_ASSET");
        assertFalse(out.get("warnings").contains("UNLIMITED"));
        out = call("0x23b872dd" + address(TO) + RECEIVER_WORD + word(9));
        assertEquals("TRANSFER_FROM", out.get("kind"));
        assertEquals("9", out.get("amountOrTokenId"));
        assertEquals(TO, out.get("owner"));
        assertEquals(RECIPIENT, out.get("recipient"));
        has(out, "AMBIGUOUS_ASSET", "OWNER_DIFFERS_FROM_SENDER");
    }

    @Test
    void distinguishesOperatorGrantFromRemovalAndChecksCanonicalBool() {
        String head = "0xa22cb465" + RECEIVER_WORD;
        Map<String, String> grant = call(head + word(1));
        assertEquals("SET_APPROVAL_FOR_ALL", grant.get("kind"));
        assertEquals("true", grant.get("approved"));
        assertEquals(RECIPIENT, grant.get("spender"));
        has(grant, "OPERATOR_APPROVAL");
        Map<String, String> revoke = call(head + word(0));
        assertEquals("false", revoke.get("approved"));
        assertFalse(revoke.get("warnings").contains("OPERATOR_APPROVAL"));
        reject(fields(head + word(2)));
    }

    @Test
    void permitShowsDeadlineAndAmountWithoutEchoingSignatureWords() {
        String head = "0xd505accf" + OWNER_WORD + RECEIVER_WORD + word(MAX) + word(123456);
        Map<String, String> out = call(head + word(27) + word(1) + word(2));
        assertEquals("PERMIT", out.get("kind"));
        assertEquals(FROM, out.get("owner"));
        assertEquals(RECIPIENT, out.get("spender"));
        assertEquals("123456", out.get("deadline"));
        assertEquals(MAX.toString(), out.get("amount"));
        has(out, "APPROVAL", "PERMIT_SIGNATURE", "UNLIMITED_APPROVAL");
        assertTrue(Collections.disjoint(out.keySet(), Arrays.asList("v", "r", "s", "data")));
        reject(fields(head + word(256) + word(1) + word(2)));
    }

    @Test
    void permit2StyleApprovalUsesItsOwnWidthsAndUnlimitedSentinel() {
        String head = "0x87517c45" + address(TO) + RECEIVER_WORD;
        BigInteger max160 = BigInteger.ONE.shiftLeft(160).subtract(BigInteger.ONE);
        BigInteger max48 = BigInteger.ONE.shiftLeft(48).subtract(BigInteger.ONE);
        Map<String, String> out = call(head + word(max160) + word(max48));
        assertEquals("PERMIT2_APPROVE", out.get("kind"));
        assertEquals(TO, out.get("token"));
        assertEquals(RECIPIENT, out.get("spender"));
        assertEquals(max160.toString(), out.get("amount"));
        assertEquals(max48.toString(), out.get("expiration"));
        has(out, "APPROVAL", "UNLIMITED_APPROVAL");
        reject(fields(head + word(max160.add(BigInteger.ONE)) + word(0)));
        reject(fields(head + word(1) + word(max48.add(BigInteger.ONE))));
    }

    @Test
    void nftTransfersCheckOffsetsLengthsAndZeroPadding() {
        String fields = OWNER_WORD + RECEIVER_WORD + word(42);
        Map<String, String> out = call("0x42842e0e" + fields);
        assertEquals("SAFE_TRANSFER_721", out.get("kind"));
        assertEquals("42", out.get("tokenId"));
        String dynamic = "0xb88d4fde" + fields;
        out = call(dynamic + word(128) + word(0));
        assertEquals("0", out.get("extraDataBytes"));
        assertFalse(out.get("warnings").contains("EXTRA_DATA"));
        String payload = "0123" + repeat("00", 30);
        out = call("0xf242432a" + fields + word(20) + word(160) + word(2) + payload);
        assertEquals("SAFE_TRANSFER_1155", out.get("kind"));
        assertEquals(RECIPIENT, out.get("recipient"));
        assertEquals("20", out.get("amount"));
        assertEquals("2", out.get("extraDataBytes"));
        has(out, "EXTRA_DATA");
        for (String invalid : new String[] {"", word(128), word(96) + word(0), word(128) + word(MAX),
                word(128) + word(1) + payload, word(128) + word(33) + payload, word(128) + word(0) + word(0)}) {
            reject(fields(dynamic + invalid));
        }
    }

    @Test
    void knownShapesRequireExactLengthAndAddressPadding() {
        String transfer = "0xa9059cbb" + RECEIVER_WORD + word(1);
        reject(fields(transfer + "00"));
        reject(fields(transfer.substring(0, transfer.length() - 2)));
        reject(fields("0xa9059cbb1" + RECEIVER_WORD.substring(1) + word(1)));
        for (String selector : Arrays.asList("a9059cbb", "095ea7b3", "23b872dd", "a22cb465", "42842e0e",
                "b88d4fde", "f242432a", "d505accf", "87517c45")) reject(fields("0x" + selector));
    }

    @Test
    void mixedValueZeroAndDeadAddressesAndUnknownCallsStayVisible() {
        Map<String, String> input = fields("0xa9059cbb" + word(0xdead) + word(0));
        input.put("to", ZERO);
        input.put("valueWei", "5");
        has(EvmTransactionReview.review(input), "BURN_ADDRESS", "ZERO_AMOUNT", "ZERO_ADDRESS", "NATIVE_VALUE_WITH_DATA");
        for (String data : new String[] {"0x12", "0xfF12ab", "0xdeadbeef42"}) {
            Map<String, String> out = call(data);
            assertEquals("UNKNOWN", out.get("kind"));
            has(out, "UNVERIFIED_CONTRACT", "UNKNOWN_CALL");
            assertFalse(out.containsKey("recipient"));
        }
        String max = "0x" + repeat("ff", 32768);
        assertEquals("0x1454fca9a69b7c15209d52a7474b3b80cfc4b80c5e1720d24c13a24d9d832c0e", call(max).get("dataHash"));
        reject(fields(max + "00"));
    }

    @Test
    void rejectsMissingExtraAndMalformedFieldsAndBadChainOrFeeLimits() {
        reject(null);
        for (String key : fields("0x").keySet()) {
            Map<String, String> in = fields("0x");
            in.remove(key);
            reject(in);
            in.put(key, null);
            reject(in);
        }
        for (String[] pair : new String[][] {{"chainId","0"}, {"expectedChainId","2"}, {"to", BAD_CASE},
                {"from",ZERO}, {"from",BAD_CASE}, {"gasPriceWei","1"}, {"maxPriorityFeePerGasWei","10000000001"},
                {"gasLimit","0"}, {"gasLimit","18446744073709551616"}, {"valueWei", MAX.add(BigInteger.ONE).toString()},
                {"maxFeePerGasWei", MAX.toString()}, {"maxFeePerBlobGas","1"}, {"nonce","0"}, {"data","0x0x00"},
                {"data","0x1"}, {"data","0xgg"}, {"data","0X00"}, {"data","0x１１"}, {"data",""}}) {
            Map<String, String> input = fields("0x");
            input.put(pair[0], pair[1]);
            reject(input);
        }
        for (String bad : new String[] {"", "-0", "+1", "1.0", "1e3", "1 ", " 1", "01", "０", "0x1", repeat("9", 5000)}) {
            Map<String, String> in = fields("0x");
            in.put("valueWei", bad);
            reject(in);
        }
    }

    private static Map<String, String> fields(String data) {
        Map<String, String> in = new LinkedHashMap<>();
        in.put("chainId", "1");
        in.put("expectedChainId", "1");
        in.put("from", FROM);
        in.put("to", TO);
        in.put("valueWei", "0");
        in.put("data", data);
        in.put("gasLimit", "21000");
        in.put("maxFeePerGasWei", "10000000000");
        in.put("maxPriorityFeePerGasWei", "1000000000");
        return in;
    }

    private static Map<String, String> call(String data) {
        return EvmTransactionReview.review(fields(data));
    }

    private static void reject(Map<String, String> in) {
        assertThrows(IllegalArgumentException.class, () -> EvmTransactionReview.review(in));
    }

    private static void has(Map<String, String> out, String... warnings) {
        assertTrue(Arrays.asList(out.get("warnings").split(",")).containsAll(Arrays.asList(warnings)), out.toString());
    }

    private static String repeat(String s, int count) { return String.join("", Collections.nCopies(count, s)); }
    private static String word(long n) { return word(BigInteger.valueOf(n)); }
    private static String word(BigInteger n) { return String.format(Locale.ROOT, "%064x", n); }
    private static String address(String value) { return word(new BigInteger(value.substring(2), 16)); }
}
