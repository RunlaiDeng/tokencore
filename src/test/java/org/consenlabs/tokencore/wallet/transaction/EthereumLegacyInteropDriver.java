package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.math.BigInteger;
import java.util.Arrays;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

/** Test-only driver for public EIP-155/EIP-1559 fixtures. */
public final class EthereumLegacyInteropDriver {
    private EthereumLegacyInteropDriver() {}

    public static void main(String[] args) throws IOException {
        if (!EthereumTransaction.class.getProtectionDomain().getCodeSource().getLocation().getPath().endsWith(".jar")) {
            throw new IllegalStateException("Interop must exercise the packaged SDK JAR");
        }
        ObjectMapper mapper = new ObjectMapper();
        JsonNode input = mapper.readTree(System.in);
        byte[] key = NumericUtil.hexToBytes(input.required("key").asText());
        try {
            System.out.println(render(mapper, input, key));
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    static ObjectNode render(ObjectMapper mapper, JsonNode input, byte[] key) {
        BigInteger chain = number(input, "chainId");
        int type = input.required("type").intValue();
        TxSignResult result;
        if (type == 0) {
            result = legacy(input).sign(chain, key);
        } else if (type == 2) {
            result = new Eip1559Transaction(chain, number(input, "nonce"), number(input, "maxPriorityFeePerGas"),
                    number(input, "maxFeePerGas"), number(input, "gasLimit"), destination(input), number(input, "value"),
                    input.required("data").asText()).sign(chain, key);
        } else {
            throw new IllegalArgumentException("Unknown fixture format");
        }
        return mapper.createObjectNode().put("raw", result.getSignedTx()).put("hash", result.getTxHash());
    }

    static EthereumTransaction legacy(JsonNode input) {
        return new EthereumTransaction(number(input, "nonce"), number(input, "gasPrice"), number(input, "gasLimit"),
                destination(input), number(input, "value"), input.required("data").asText());
    }

    private static BigInteger number(JsonNode input, String name) {
        return new BigInteger(input.required(name).asText());
    }

    private static String destination(JsonNode input) {
        JsonNode value = input.required("to");
        return value.isNull() ? null : value.asText();
    }
}
