import io.github.runlaideng.tokencore.cardano.CardanoAssetPayment;
import io.github.runlaideng.tokencore.cardano.CardanoAssetPayment.Amount;
import io.github.runlaideng.tokencore.cardano.CardanoAssetPayment.Input;
import io.github.runlaideng.tokencore.cardano.CardanoAssetPayment.AssetId;
import io.github.runlaideng.tokencore.cardano.CardanoAssetPayment.ProtocolParameters;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import static io.github.runlaideng.tokencore.cardano.CardanoAdaPayment.Network;

public class VerifyPackaged {
    private static final String P1="11".repeat(28),P2="22".repeat(28),F="55".repeat(32),S="aa".repeat(32);
    private static final AssetId A=new AssetId(P1,"ff"),B=new AssetId(P1,"0102"),
            C=new AssetId(P2,"ff"),D=new AssetId(P2,""),E=new AssetId(P2,"ff".repeat(32)),
            G=new AssetId(P1,""),H=new AssetId(P1,"ff".repeat(32));
    private static final BigInteger MAX=BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    private static final ProtocolParameters PARAMS=new ProtocolParameters(4310,44,155381,5000,16384);
    static BigInteger n(long v) { return BigInteger.valueOf(v); }
    static String get(Properties p,String label,String field) { return p.getProperty(label+"."+field); }
    static Input input(Properties p,String label,String hash,int index,long lovelace,Map<AssetId,BigInteger> assets) {
        return new Input(hash,index,get(p,label,"sender"),new Amount(lovelace,assets));
    }
    static void verify(Properties p,String label,Network network,List<Input> inputs,Amount amount) {
        CardanoAssetPayment pay=new CardanoAssetPayment(network,inputs,get(p,label,"sender"),get(p,label,"recipient"),
                amount,250000,179000001,PARAMS);
        byte[] seed=new byte[32];Arrays.fill(seed,(byte)31);
        var signed=pay.sign(network,seed);
        if(!signed.getCborHex().equals(get(p,label,"hex")) || !signed.getTransactionId().equals(get(p,label,"id"))) {
            throw new AssertionError(label+" differs from the independent packaged fixture");
        }
        System.out.println(label+": full CBOR, witness and transaction hash match CSL");
    }
    public static void main(String[] args) throws Exception {
        var source=CardanoAssetPayment.class.getProtectionDomain().getCodeSource().getLocation();
        if(!source.getPath().endsWith(".jar")) throw new AssertionError("Not testing the packaged Cardano JAR");
        Properties p=new Properties();
        try(var in=Files.newInputStream(Path.of(args[0]))) {p.load(in);}
        verify(p,"mixed",Network.TESTNET,List.of(
                input(p,"mixed",S,1,10_000_000,Map.of(A,n(8),C,n(10),D,MAX)),
                input(p,"mixed",F,4,7_000_000,Map.of(A,n(7),B,n(2),E,n(1)))),
                new Amount(5_000_000,Map.of(A,n(9),C,n(7),D,MAX)));
        verify(p,"all",Network.MAINNET,List.of(input(p,"all",F,0,4_250_000,Map.of(G,n(1),H,n(3)))),
                new Amount(4_000_000,Map.of(G,n(1),H,n(3))));
        verify(p,"adaChange",Network.TESTNET,List.of(input(p,"adaChange",F,0,6_250_000,Map.of(G,n(1)))),
                new Amount(4_000_000,Map.of(G,n(1))));
    }
}
