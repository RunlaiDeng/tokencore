package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Batch bridge for the independent ethers ABI and type-2 hash comparison. */
public final class EvmReviewInteropDriver {
    private EvmReviewInteropDriver() {}

    public static void main(String[] args) throws Exception {
        if (!Eip1559Transaction.class.getProtectionDomain().getCodeSource()
                .getLocation().getPath().endsWith(".jar")) {
            throw new IllegalStateException("Use the packaged candidate");
        }
        ObjectMapper json = new ObjectMapper();
        List<Map<String, String>> results = new ArrayList<>();
        for (JsonNode item : json.readTree(System.in)) {
            Eip1559Transaction tx = new Eip1559Transaction(
                new BigInteger(item.get("chainId").asText()), new BigInteger(item.get("nonce").asText()),
                new BigInteger(item.get("maxPriorityFeePerGas").asText()), new BigInteger(item.get("maxFeePerGas").asText()),
                new BigInteger(item.get("gasLimit").asText()), item.get("to").asText(),
                new BigInteger(item.get("value").asText()), item.get("data").asText());
            results.add(tx.review(new BigInteger(item.get("expectedChainId").asText()), item.get("from").asText()));
        }
        json.writeValue(System.out, results);
    }
}
