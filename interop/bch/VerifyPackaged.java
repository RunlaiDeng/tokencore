import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.BitcoinCashAddress;
import org.consenlabs.tokencore.wallet.address.BitcoinCashAddress.Network;
import org.consenlabs.tokencore.wallet.transaction.BitcoinCashPayment;
import org.consenlabs.tokencore.wallet.transaction.TxSignResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

public class VerifyPackaged {
    public static void main(String[] args)throws Exception {
        if(!BitcoinCashPayment.class.getProtectionDomain().getCodeSource().getLocation().getPath().endsWith(".jar"))
            throw new AssertionError("Not testing packaged core JAR");
        ObjectMapper mapper=new ObjectMapper();
        JsonNode fixture;
        try(var in=Files.newInputStream(Path.of(args[0]))) {fixture=mapper.readTree(in);}
        ObjectNode result=mapper.createObjectNode();
        byte[] key=new byte[32];key[31]=2;
        for(JsonNode v:fixture.path("vectors")) {
            JsonNode c=v.path("case");
            String prefix=c.path("prefix").asText();
            Network network=prefix.equals("bitcoincash")?Network.MAINNET:
                    prefix.equals("bchtest")?Network.TESTNET:Network.REGTEST;
            String sender=v.path("sender").asText(),recipient=v.path("recipient").asText();
            if(!BitcoinCashAddress.fromPrivateKey(network,key).encode().equals(sender) ||
                    !NumericUtil.bytesToHex(BitcoinCashAddress.decode(network,recipient).lockingBytecode())
                        .equals(v.path("recipientScript").asText())) throw new AssertionError("Address mismatch");
            List<BitcoinCashPayment.Input> inputs=new ArrayList<>();
            for(JsonNode ref:c.path("refs"))inputs.add(new BitcoinCashPayment.Input(ref.get(0).asText(),
                    ref.get(1).asLong(),ref.get(2).asLong(),v.path("senderScript").asText()));
            BitcoinCashPayment payment=new BitcoinCashPayment(network,inputs,sender,recipient,
                    c.path("amount").asLong(),c.path("fee").asLong());
            TxSignResult signed=payment.sign(network,key);
            if(!signed.getSignedTx().equals(v.path("hex").asText()) || !signed.getTxHash().equals(v.path("txid").asText()) ||
                    payment.getChangeSatoshis()!=v.path("change").asLong()) throw new AssertionError("Signed tx mismatch");
            result.put(c.path("label").asText(),signed.getSignedTx());
        }
        System.out.println(mapper.writeValueAsString(result));
    }
}
