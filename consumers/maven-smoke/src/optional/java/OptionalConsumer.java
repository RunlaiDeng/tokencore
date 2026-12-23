import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.runlaideng.tokencore.ton.TonV4R2Transfer;
import io.github.runlaideng.tokencore.ton.TonV5R1Transfer;
import io.github.runlaideng.tokencore.cardano.CardanoAdaPayment;
import org.consenlabs.tokencore.bitcoin.BitcoinTaprootPsbt;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import java.io.File;
import java.io.FileInputStream;
import java.util.Arrays;
import java.util.Properties;

public class OptionalConsumer extends CoreConsumer {
    public static void main(String[] args) throws Exception {
        CoreConsumer.main(args);
        packaged(TonV5R1Transfer.class, "tokencore-ton", args);
        packaged(CardanoAdaPayment.class, "tokencore-cardano", args);
        packaged(BitcoinTaprootPsbt.class, "tokencore-bitcoin", args);
        byte[] seed = new byte[32];
        for (int i = 0; i < seed.length; i++) seed[i] = (byte) i;
        var ton = new ObjectMapper().readTree(new File(args[0],
                "ton/src/test/resources/ton-wallet-v5r1-sdk-vectors.json"));
        check(TonV5R1Transfer.deriveAddress(TonV4R2Transfer.Network.MAINNET, 42, seed)
                .equals(ton.path("mainNative").path("address").asText()), "Official TON SDK address");
        Properties ada = new Properties();
        try (var input = new FileInputStream(new File(args[0],
                "cardano/src/test/resources/cardano-payment.properties"))) {
            ada.load(input);
        }
        Arrays.fill(seed, (byte) 31);
        check(CardanoAdaPayment.enterpriseAddress(CardanoAdaPayment.Network.TESTNET, seed)
                .equals(ada.getProperty("sender")), "Independent CSL address");
        byte[] key = NumericUtil.hexToBytes("cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115");
        check(NumericUtil.bytesToHex(BitcoinTaprootPsbt.bip86OutputScript(key))
                .equals("5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c"), "BIP86 script");
        System.out.println("Packaged optional TON, Cardano and Bitcoin vectors");
    }
}
