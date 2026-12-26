package org.consenlabs.tokencore.wallet.transaction;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.wallet.address.EvmAddress;

/**
 * Offline EVM call and execution-fee preview. Selectors identify possible ABI shapes only.
 * No code lookup, execution simulation, signature verification or authorization is performed.
 */
public final class EvmTransactionReview {
    static final int MAX_DATA_BYTES = 32768;
    private static final Pattern HEX = Pattern.compile("0x[0-9a-fA-F]*");
    private static final Pattern DECIMAL = Pattern.compile("0|[1-9][0-9]{0,77}");
    private static final List<String> FIELDS = Arrays.asList("chainId", "expectedChainId", "from", "to",
            "valueWei", "data", "gasLimit", "gasPriceWei", "maxFeePerGasWei", "maxPriorityFeePerGasWei");
    private static final String ZERO = "0x0000000000000000000000000000000000000000";
    private static final String DEAD = "0x000000000000000000000000000000000000dead";

    private final Map<String, String> result = new LinkedHashMap<>();
    private final Set<String> warnings = new LinkedHashSet<>();

    private EvmTransactionReview() {}

    /**
     * Requires chainId, independently chosen expectedChainId, from, to, valueWei, data, gasLimit
     * and either gasPriceWei or both maxFeePerGasWei and maxPriorityFeePerGasWei. Numbers are
     * canonical unsigned decimal strings. Empty calldata is "0x". All addresses use 0x hex.
     *
     * @return immutable string fields, including kind, warnings (CSV), raw-unit amounts and fee caps
     * @throws IllegalArgumentException for invalid fields, wrong chain or malformed known calldata
     */
    public static Map<String, String> review(Map<String, String> fields) {
        if (fields == null || fields.size() > FIELDS.size()) {
            throw new IllegalArgumentException("Invalid EVM review fields");
        }
        Map<String, String> input = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : fields.entrySet()) {
            Object key = entry.getKey();
            Object value = entry.getValue();
            if (!(key instanceof String) || !(value instanceof String) || !FIELDS.contains(key)
                    || input.put((String) key, (String) value) != null) {
                throw new IllegalArgumentException("Expected unique supported EVM review string fields");
            }
        }
        EvmTransactionReview review = new EvmTransactionReview();
        review.read(input);
        return Collections.unmodifiableMap(review.result);
    }

    private void read(Map<String, String> input) {
        boolean legacy = input.containsKey("gasPriceWei");
        int chainBits = legacy ? 64 : 256;
        BigInteger chain = number(input, "chainId", chainBits, true);
        if (!chain.equals(number(input, "expectedChainId", chainBits, true))) {
            throw new IllegalArgumentException("Unexpected EVM chain ID");
        }
        String from = EvmAddress.toChecksum(input.get("from"));
        if (ZERO.equals(from)) throw new IllegalArgumentException("Zero sender is not supported");
        result.put("chainId", chain.toString());
        result.put("from", from);
        result.put("to", EvmAddress.toChecksum(input.get("to")));
        BigInteger value = number(input, "valueWei", 256, false);
        result.put("valueWei", value.toString());
        fees(input, legacy, value);

        String data = input.get("data");
        if (data == null || data.length() > 2 + 2 * MAX_DATA_BYTES || (data.length() & 1) != 0
                || !HEX.matcher(data).matches()) {
            throw new IllegalArgumentException("Expected 0x-prefixed calldata up to 32768 bytes");
        }
        data = data.toLowerCase(Locale.ROOT);
        String selector = data.substring(0, Math.min(data.length(), 10));
        result.put("selector", selector);
        result.put("dataBytes", Integer.toString((data.length() - 2) / 2));
        result.put("dataHash", "0x" + Hash.keccak256(data));
        if (data.length() == 2) {
            result.put("kind", "NATIVE_TRANSFER");
            result.put("recipient", result.get("to"));
            if (value.signum() == 0) warnings.add("ZERO_AMOUNT");
        } else {
            warnings.add("UNVERIFIED_CONTRACT");
            if (value.signum() > 0) warnings.add("NATIVE_VALUE_WITH_DATA");
            result.put("kind", decode(selector, new Arguments(data.substring(selector.length()))));
        }
        for (String field : Arrays.asList("to", "recipient", "owner", "spender", "token")) {
            if (ZERO.equals(result.get(field))) warnings.add("ZERO_ADDRESS");
            if (DEAD.equalsIgnoreCase(result.get(field))) warnings.add("BURN_ADDRESS");
        }
        if (result.containsKey("owner") && !from.equals(result.get("owner"))) {
            warnings.add("OWNER_DIFFERS_FROM_SENDER");
        }
        result.put("warnings", String.join(",", warnings));
    }

    private void fees(Map<String, String> input, boolean legacy, BigInteger value) {
        BigInteger gas = number(input, "gasLimit", 64, true);
        BigInteger price;
        if (legacy) {
            if (input.containsKey("maxFeePerGasWei") || input.containsKey("maxPriorityFeePerGasWei")) {
                throw new IllegalArgumentException("Cannot mix legacy and EIP-1559 prices");
            }
            price = number(input, "gasPriceWei", 256, false);
            result.put("gasPriceWei", price.toString());
        } else {
            price = number(input, "maxFeePerGasWei", 256, false);
            BigInteger tip = number(input, "maxPriorityFeePerGasWei", 256, false);
            if (tip.compareTo(price) > 0) throw new IllegalArgumentException("Priority fee exceeds fee cap");
            result.put("maxFeePerGasWei", price.toString());
            result.put("maxPriorityFeePerGasWei", tip.toString());
        }
        BigInteger execution = gas.multiply(price);
        BigInteger total = value.add(execution);
        if (total.bitLength() > 256) throw new IllegalArgumentException("Maximum debit exceeds uint256");
        if (price.signum() == 0) warnings.add("ZERO_FEE_CAP");
        if (gas.compareTo(BigInteger.valueOf(21000)) < 0) warnings.add("BELOW_BASE_GAS");
        result.put("feeModel", legacy ? "LEGACY" : "EIP1559");
        result.put("gasLimit", gas.toString());
        result.put("maxExecutionFeeWei", execution.toString());
        result.put("maxTotalWei", total.toString());
    }

    private static BigInteger number(Map<String, String> input, String field, int bits, boolean positive) {
        String value = input.get(field);
        if (value == null || !DECIMAL.matcher(value).matches()) {
            throw new IllegalArgumentException("Expected canonical decimal " + field);
        }
        BigInteger n = new BigInteger(value);
        if (n.bitLength() > bits || (positive && n.signum() == 0)) {
            throw new IllegalArgumentException("Out of range " + field);
        }
        return n;
    }

    private String decode(String selector, Arguments args) {
        switch (selector) {
            case "0xa9059cbb": // transfer(address,uint256)
                args.exactWords(2);
                result.put("recipient", args.address(0));
                amount(args.uint(1));
                return "TRANSFER";
            case "0x095ea7b3": // approve(address,uint256) is shared by ERC-20 and ERC-721
                args.exactWords(2);
                result.put("spender", args.address(0));
                result.put("amountOrTokenId", args.uint(1).toString());
                warnings.add("AMBIGUOUS_ASSET");
                approval(args.uint(1), 256);
                return "APPROVE";
            case "0x87517c45": // Permit2-style approve(address,address,uint160,uint48)
                args.exactWords(4);
                requireAbi(args.uint(2).bitLength() <= 160 && args.uint(3).bitLength() <= 48);
                result.put("token", args.address(0));
                result.put("spender", args.address(1));
                amount(args.uint(2));
                result.put("expiration", args.uint(3).toString());
                approval(args.uint(2), 160);
                return "PERMIT2_APPROVE";
            case "0x23b872dd": // transferFrom(address,address,uint256)
                args.exactWords(3);
                transferParties(args);
                result.put("amountOrTokenId", args.uint(2).toString());
                warnings.add("AMBIGUOUS_ASSET");
                return "TRANSFER_FROM";
            case "0xa22cb465": // setApprovalForAll(address,bool)
                args.exactWords(2);
                result.put("spender", args.address(0));
                BigInteger flag = args.uint(1);
                requireAbi(flag.bitLength() <= 1);
                result.put("approved", Boolean.toString(flag.signum() == 1));
                if (flag.signum() == 1) warnings.add("OPERATOR_APPROVAL");
                return "SET_APPROVAL_FOR_ALL";
            case "0x42842e0e": // safeTransferFrom(address,address,uint256)
            case "0xb88d4fde": // safeTransferFrom(address,address,uint256,bytes)
                if ("0x42842e0e".equals(selector)) args.exactWords(3);
                else extraData(args, 4);
                transferParties(args);
                result.put("tokenId", args.uint(2).toString());
                return "SAFE_TRANSFER_721";
            case "0xf242432a": // safeTransferFrom(address,address,uint256,uint256,bytes)
                extraData(args, 5);
                transferParties(args);
                result.put("tokenId", args.uint(2).toString());
                amount(args.uint(3));
                return "SAFE_TRANSFER_1155";
            case "0xd505accf": // permit(address,address,uint256,uint256,uint8,bytes32,bytes32)
                args.exactWords(7);
                requireAbi(args.uint(4).bitLength() <= 8);
                result.put("owner", args.address(0));
                result.put("spender", args.address(1));
                amount(args.uint(2));
                result.put("deadline", args.uint(3).toString());
                warnings.add("PERMIT_SIGNATURE");
                approval(args.uint(2), 256);
                return "PERMIT";
            default:
                warnings.add("UNKNOWN_CALL");
                return "UNKNOWN";
        }
    }

    private void transferParties(Arguments args) {
        result.put("owner", args.address(0));
        result.put("recipient", args.address(1));
    }

    private void amount(BigInteger n) {
        result.put("amount", n.toString());
        if (n.signum() == 0) warnings.add("ZERO_AMOUNT");
    }

    private void approval(BigInteger n, int bits) {
        warnings.add("APPROVAL");
        if (n.equals(BigInteger.ONE.shiftLeft(bits).subtract(BigInteger.ONE))) warnings.add("UNLIMITED_APPROVAL");
    }

    private void extraData(Arguments args, int headWords) {
        int size = args.trailingBytes(headWords);
        result.put("extraDataBytes", Integer.toString(size));
        if (size > 0) warnings.add("EXTRA_DATA");
    }

    private static void requireAbi(boolean valid) {
        if (!valid) throw new IllegalArgumentException("Noncanonical calldata for recognized selector");
    }

    /** ABI words exclude the four-byte selector. Offsets and lengths on the wire are in bytes. */
    private static final class Arguments {
        private final String hex;

        Arguments(String hex) { this.hex = hex; }

        void exactWords(int count) {
            requireAbi(hex.length() == count * 64);
        }

        BigInteger uint(int index) {
            return new BigInteger(hex.substring(index * 64, (index + 1) * 64), 16);
        }

        String address(int index) {
            requireAbi(hex.startsWith("000000000000000000000000", index * 64));
            return EvmAddress.toChecksum("0x" + hex.substring(index * 64 + 24, (index + 1) * 64));
        }

        int trailingBytes(int headWords) {
            // One dynamic argument, last in the head. Check length before narrowing or indexing.
            requireAbi(hex.length() >= (headWords + 1) * 64);
            requireAbi(uint(headWords - 1).equals(BigInteger.valueOf(headWords * 32L)));
            BigInteger length = uint(headWords);
            requireAbi(length.compareTo(BigInteger.valueOf(MAX_DATA_BYTES)) <= 0);
            int size = length.intValue();
            exactWords(headWords + 1 + (size + 31) / 32);
            for (int offset = (headWords + 1) * 64 + size * 2; offset < hex.length(); offset++) {
                requireAbi(hex.charAt(offset) == '0');
            }
            return size;
        }
    }
}
