package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.io.IOException;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

/** Offline interop runner for the public synthetic inputs constructed by the test harness. */
public final class SolanaAtomicSvmDriver {
    private SolanaAtomicSvmDriver() {}

    public static void main(String[] args) throws IOException {
        String location = SolanaAtomicTokenPayment.class.getProtectionDomain().getCodeSource().getLocation().getPath();
        if (!location.endsWith(".jar")) throw new IllegalStateException("Interop must exercise the packed SDK JAR");
        ObjectMapper mapper = new ObjectMapper();
        JsonNode input = mapper.readTree(System.in);
        System.out.println(render(mapper, input));
    }

    static ObjectNode render(ObjectMapper mapper, JsonNode input) {
        SolanaAtomicTokenPayment payment = payment(input);
        byte[] seed = NumericUtil.hexToBytes(input.required("seed").asText());
        try {
            TxSignResult tx = payment.sign(seed);
            return mapper.createObjectNode().put("recipientAta", payment.recipientTokenAccount())
                    .put("unsigned", Base64.getEncoder().encodeToString(payment.encodeUnsigned()))
                    .put("signed", tx.getSignedTx()).put("txid", tx.getTxHash());
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    static SolanaAtomicTokenPayment payment(JsonNode input) {
        return new SolanaAtomicTokenPayment(input.required("payer").asText(), input.required("recipient").asText(),
                input.required("mint").asText(), new BigInteger(input.required("amount").asText()),
                input.required("decimals").intValue(), input.required("blockhash").asText(),
                SolanaTokenTransfer.Program.valueOf(input.required("program").asText()),
                SolanaTransfer.Format.valueOf(input.required("format").asText()),
                snapshot(input.required("mintSnapshot")), snapshot(input.required("sourceSnapshot")),
                Optional.ofNullable(snapshot(input.required("destinationSnapshot"))));
    }

    private static SolanaAtomicTokenPayment.AccountSnapshot snapshot(JsonNode account) {
        if (account.isNull()) return null;
        return new SolanaAtomicTokenPayment.AccountSnapshot(account.required("address").asText(),
                account.required("owner").asText(), account.required("executable").asBoolean(),
                Base64.getDecoder().decode(account.required("data").asText()));
    }
}
