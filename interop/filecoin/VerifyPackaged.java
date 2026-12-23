import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.FilecoinAddressCreator;
import org.consenlabs.tokencore.wallet.address.FilecoinEvmAddress;
import org.consenlabs.tokencore.wallet.address.FilecoinEvmAddress.Network;
import org.consenlabs.tokencore.wallet.transaction.FileTransaction;
import org.consenlabs.tokencore.wallet.transaction.TxSignResult;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

public class VerifyPackaged {
    private static final BigInteger AMOUNT=new BigInteger("10000000000000000000"),
            CAP=BigInteger.valueOf(65537), PREMIUM=BigInteger.valueOf(128);
    private static void expect(Properties p,String label,String key,String value) {
        if(!p.getProperty(label+"."+key).equals(value)) throw new AssertionError(label+" "+key+" differs from SDK");
    }
    private static void verify(Properties p,String label,FileTransaction tx) {
        byte[] publicFixture=new byte[32];publicFixture[31]=2;
        TxSignResult signed=tx.sign(publicFixture);
        expect(p,label,"unsigned",NumericUtil.bytesToHex(tx.encodeUnsigned()));
        expect(p,label,"cid",tx.unsignedMessageCid());
        expect(p,label,"digest",signed.getTxHash());
        expect(p,label,"rsv",signed.getSignedTx());
        expect(p,label,"method",Long.toString(tx.getMethod()));
        expect(p,label,"to",tx.getRecipient());
        System.out.println(label+": unsigned CBOR, CID, digest and RSV match independent iso-filecoin");
    }
    public static void main(String[] args)throws Exception {
        if(!FileTransaction.class.getProtectionDomain().getCodeSource().getLocation().getPath().endsWith(".jar"))
            throw new AssertionError("Not testing the packaged core JAR");
        Properties p=new Properties();
        try(var in=Files.newInputStream(Path.of(args[0]))) {p.load(in);}
        for(Network network:Network.values()) {
            String net=network==Network.MAINNET?"mainnet":"testnet";
            String label=net+".bls",from=p.getProperty(label+".from"),to=p.getProperty(label+".to");
            expect(p,label,"recipientBytes",NumericUtil.bytesToHex(FilecoinAddressCreator.decodeProtocolThree(to)));
            verify(p,label,new FileTransaction(from,to,AMOUNT,7,54321,CAP,PREMIUM));
            label=net+".evm";
            FilecoinEvmAddress target=FilecoinEvmAddress.fromEthereumAddress(network,p.getProperty(label+".ethAddress"));
            expect(p,label,"to",target.toFilecoinAddress());
            expect(p,label,"recipientBytes",NumericUtil.bytesToHex(target.toBytes()));
            expect(p,label,"ethAddress",FilecoinEvmAddress.fromFilecoinAddress(network,target.toFilecoinAddress()).toEthereumAddress());
            verify(p,label,FileTransaction.toEvmRecipient(from,target,AMOUNT,7,54321,CAP,PREMIUM));
        }
    }
}
