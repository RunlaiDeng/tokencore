package org.consenlabs.tokencore.wallet.transaction;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

/** Build a standard ERC-20 transfer, not a blind arbitrary-calldata request. */
public final class Erc20Transfer {
    private static final String SELECTOR = "a9059cbb"; // transfer(address,uint256)
    private static final String ZERO_ADDRESS = "0000000000000000000000000000000000000000";

    private Erc20Transfer() {}

    /**
     * Caller must approve the token contract, recipient, raw token amount and fee details
     * on the independently selected chain. This does not resolve ENS, call RPC or broadcast.
     */
    public static Eip1559Transaction build(BigInteger chainId, BigInteger nonce, BigInteger maxPriorityFeePerGas,
            BigInteger maxFeePerGas, BigInteger gasLimit, String tokenContract, String recipient, BigInteger amount) {
        return new Eip1559Transaction(chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit,
                "0x" + address("token contract", tokenContract), BigInteger.ZERO, encodeCalldata(recipient, amount));
    }

    public static String encodeCalldata(String recipient, BigInteger amount) {
        String receiver = address("recipient", recipient);
        if (amount == null || amount.signum() <= 0 || amount.bitLength() > 256) {
            throw new IllegalArgumentException("ERC-20 amount must be positive uint256 base units");
        }
        String amountHex = amount.toString(16);
        return "0x" + SELECTOR + padHex(receiver) + padHex(amountHex);
    }

    private static String padHex(String word) {
        final String zero = "0000000000000000000000000000000000000000000000000000000000000000";
        return zero.substring(word.length()) + word;
    }

    private static String address(String field, String value) {
        if (value == null || !value.matches("0x[0-9a-fA-F]{40}")) {
            throw new IllegalArgumentException("Invalid Ethereum-compatible " + field + " address");
        }
        String address = value.substring(2);
        String lower = address.toLowerCase(Locale.ROOT);
        if (lower.equals(ZERO_ADDRESS)) {
            throw new IllegalArgumentException("Zero " + field + " is not accepted for ERC-20 payment");
        }
        if (!address.equals(lower) && !address.equals(address.toUpperCase(Locale.ROOT))) {
            String hash = NumericUtil.bytesToHex(Hash.keccak256(lower.getBytes(StandardCharsets.US_ASCII)));
            for (int i = 0; i < address.length(); i++) {
                char c = lower.charAt(i);
                if (c >= 'a' && c <= 'f') {
                    if ((Character.digit(hash.charAt(i), 16) >= 8) != Character.isUpperCase(address.charAt(i))) {
                        throw new IllegalArgumentException("Wrong EIP-55 checksum for " + field);
                    }
                }
            }
        }
        return lower;
    }
}
