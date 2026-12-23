import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.collect.ImmutableList;
import io.eblock.eos4j.api.vo.SignParam;
import org.bitcoinj.crypto.ChildNumber;
import org.consenlabs.tokencore.wallet.address.BitcoinCashAddress;
import org.consenlabs.tokencore.wallet.model.BIP44Util;
import org.consenlabs.tokencore.wallet.transaction.CosmosCw20Transfer;
import org.consenlabs.tokencore.wallet.transaction.EOSCreateAccount;
import org.consenlabs.tokencore.wallet.transaction.EOSTransaction;
import org.consenlabs.tokencore.wallet.transaction.TxSignResult;
import java.math.BigInteger;
import java.io.File;

public class CoreConsumer {
    // The old public constructors must link without a consumer adding an EOS SDK.
    // Never call them; EOS here is legacy compatibility, not a certified network.
    static EOSTransaction transfer(SignParam p) {
        return new EOSTransaction(p, "contract", "from", "to", "0 EOS", "");
    }
    static EOSCreateAccount create(SignParam p) {
        return new EOSCreateAccount(p, "creator", "newname", "fixture", 0L);
    }
    static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
    static void packaged(Class<?> type, String artifact, String[] args) throws Exception {
        File expected = new File(args[1], "io/github/runlaideng/" + artifact + "/" + args[2]
                + "/" + artifact + "-" + args[2] + ".jar").getCanonicalFile();
        File actual = new File(type.getProtectionDomain().getCodeSource().getLocation().toURI());
        // Gradle may store artifacts in the dependency cache. Require byte identity and JAR execution.
        check(actual.isFile() && actual.getName().equals(expected.getName())
                && java.util.Arrays.equals(java.nio.file.Files.readAllBytes(actual.toPath()),
                    java.nio.file.Files.readAllBytes(expected.toPath())), "Wrong package: " + artifact);
    }
    static BigInteger n(JsonNode c, String field) {
        return new BigInteger(c.path(field).asText());
    }
    public static void main(String[] args) throws Exception {
        packaged(CosmosCw20Transfer.class, "tokencore", args);
        EOSTransaction.class.getConstructor(SignParam.class, String.class, String.class,
                String.class, String.class, String.class);
        EOSCreateAccount.class.getConstructor(SignParam.class, String.class, String.class, String.class, Long.class);
        ImmutableList<ChildNumber> path = BIP44Util.generatePath("m/44'/145'/0'");
        check(path.size() == 3, "Guava public type linkage");
        byte[] scalar = new byte[32];
        scalar[31] = 2; // Deliberately public fixture; never fund.
        check(BitcoinCashAddress.fromPrivateKey(BitcoinCashAddress.Network.MAINNET, scalar).encode()
                .equals("bitcoincash:qqr2l4rteh7j9mu54sfz4gglysfyfgm7esufu9gq2x"), "BCH address vector");
        JsonNode vectors = new ObjectMapper().readTree(new File(args[0],
                "src/test/resources/cosmos-cw20/vector.json")).path("vectors");
        check(vectors.size() == 3, "Missing independent CosmJS fixtures");
        for (JsonNode v : vectors) {
            JsonNode c = v.path("case");
            String chain = c.path("chainId").asText();
            CosmosCw20Transfer payment = new CosmosCw20Transfer(c.path("prefix").asText(), chain,
                    v.path("sender").asText(), v.path("contract").asText(), v.path("recipient").asText(),
                    n(c, "amount"), c.path("feeDenom").asText(), n(c, "fee"),
                    n(c, "account"), n(c, "sequence"), n(c, "gas"), c.path("memo").asText(), n(c, "timeout"));
            TxSignResult result = payment.sign(chain, scalar);
            check(result.getTxHash().equals(v.path("txHash").asText())
                    && result.getSignedTx().equals(v.path("raw").asText()), "CW20 signed bytes");
        }
        System.out.println("Packaged core: EOS and Guava public linkage, BCH address and 3 CosmJS transaction vectors");
    }
}
