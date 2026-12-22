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
            ObjectNode result = mapper.createObjectNode().put("recipientAta", payment.recipientTokenAccount())
                    .put("unsigned", Base64.getEncoder().encodeToString(payment.encodeUnsigned()))
                    .put("signed", tx.getSignedTx()).put("txid", tx.getTxHash());
            payment.transferFeeQuote().ifPresent(q -> result.putObject("feeQuote").put("mintAddress", q.mintAddress())
                    .put("decimals", q.decimals()).put("observedEpoch", q.observedEpoch().toString())
                    .put("grossAmount", q.grossAmount().toString()).put("expectedFee", q.expectedFee().toString())
                    .put("netAmount", q.netAmount().toString()).put("feeScheduleStartEpoch", q.feeScheduleStartEpoch().toString())
                    .put("feeBasisPoints", q.feeBasisPoints()).put("maximumFee", q.maximumFee().toString()));
            return result;
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    static SolanaAtomicTokenPayment payment(JsonNode input) {
        if (input.has("observedEpoch")) {
            SolanaAtomicTokenPayment.TransferFeeQuote fee = SolanaAtomicTokenPayment.quoteToken2022TransferFee(
                    input.required("mint").asText(), new BigInteger(input.required("amount").asText()),
                    input.required("decimals").intValue(), new BigInteger(input.required("observedEpoch").asText()),
                    snapshot(input.required("mintSnapshot")));
            return againstQuote(input, fee);
        }
        return new SolanaAtomicTokenPayment(input.required("payer").asText(), input.required("recipient").asText(),
                input.required("mint").asText(), new BigInteger(input.required("amount").asText()),
                input.required("decimals").intValue(), input.required("blockhash").asText(),
                SolanaTokenTransfer.Program.valueOf(input.required("program").asText()),
                SolanaTransfer.Format.valueOf(input.required("format").asText()),
                snapshot(input.required("mintSnapshot")), snapshot(input.required("sourceSnapshot")),
                Optional.ofNullable(snapshot(input.required("destinationSnapshot"))));
    }

    static SolanaAtomicTokenPayment againstQuote(JsonNode input, SolanaAtomicTokenPayment.TransferFeeQuote fee) {
        return SolanaAtomicTokenPayment.withToken2022TransferFee(input.required("payer").asText(),
                input.required("recipient").asText(), fee, input.required("blockhash").asText(),
                SolanaTransfer.Format.valueOf(input.required("format").asText()),
                snapshot(input.required("mintSnapshot")), snapshot(input.required("sourceSnapshot")),
                Optional.ofNullable(snapshot(input.required("destinationSnapshot"))));
    }

    static SolanaAtomicTokenPayment.AccountSnapshot snapshot(JsonNode account) {
        if (account.isNull()) return null;
        return new SolanaAtomicTokenPayment.AccountSnapshot(account.required("address").asText(),
                account.required("owner").asText(), account.required("executable").asBoolean(),
                Base64.getDecoder().decode(account.required("data").asText()));
    }
}
