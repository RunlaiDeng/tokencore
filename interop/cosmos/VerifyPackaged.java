import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.CosmosAddressCreator;
import org.consenlabs.tokencore.wallet.transaction.CosmosCw20Transfer;
import org.consenlabs.tokencore.wallet.transaction.TxSignResult;

public class VerifyPackaged {
    private static BigInteger n(JsonNode c,String name){return new BigInteger(c.path(name).asText());}
    public static void main(String[] args)throws Exception {
        if(!CosmosCw20Transfer.class.getProtectionDomain().getCodeSource().getLocation().getPath().endsWith(".jar"))
            throw new AssertionError("Not testing packaged core JAR");
        ObjectMapper mapper=new ObjectMapper();
        JsonNode data;
        try(var in=Files.newInputStream(Path.of(args[0]))){data=mapper.readTree(in);}
        ObjectNode result=mapper.createObjectNode();
        byte[] seed=new byte[32];seed[31]=2;
        for(JsonNode v:data.path("vectors")){
            JsonNode c=v.path("case");String label=c.path("label").asText(),chain=c.path("chainId").asText(),prefix=c.path("prefix").asText();
            String sender=v.path("sender").asText(),recipient=v.path("recipient").asText(),contract=v.path("contract").asText();
            CosmosAddressCreator addresses=new CosmosAddressCreator(prefix);
            if(!addresses.fromPrivateKey(seed).equals(sender) || !NumericUtil.bytesToHex(addresses.decodeContractAddress(contract))
                    .equals(v.path("contractPayloadHex").asText())) throw new AssertionError("Address mismatch");
            CosmosCw20Transfer transfer=new CosmosCw20Transfer(prefix,chain,sender,contract,recipient,n(c,"amount"),
                    c.path("feeDenom").asText(),n(c,"fee"),n(c,"account"),n(c,"sequence"),n(c,"gas"),c.path("memo").asText(),n(c,"timeout"));
            String messageHex=NumericUtil.bytesToHex(transfer.encodeMessage());
            if(!messageHex.equals(v.path("messageHex").asText()) ||
                    !new String(transfer.encodeExecuteJson(),StandardCharsets.UTF_8).equals(v.path("json").asText()))
                throw new AssertionError("Unsigned message mismatch");
            TxSignResult signed=transfer.sign(chain,seed);
            if(!signed.getSignedTx().equals(v.path("raw").asText()) || !signed.getTxHash().equals(v.path("txHash").asText()))
                throw new AssertionError("Signed wire mismatch");
            ObjectNode actual=result.putObject(label);
            actual.put("raw",signed.getSignedTx());actual.put("txHash",signed.getTxHash());
        }
        System.out.println(mapper.writeValueAsString(result));
    }
}
