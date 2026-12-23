package io.github.runlaideng.tokencore.cardano;

import io.github.runlaideng.tokencore.cardano.CardanoAdaPayment.Network;
import io.github.runlaideng.tokencore.cardano.CardanoAssetPayment.Amount;
import io.github.runlaideng.tokencore.cardano.CardanoAssetPayment.AssetId;
import io.github.runlaideng.tokencore.cardano.CardanoAssetPayment.Input;
import io.github.runlaideng.tokencore.cardano.CardanoAssetPayment.ProtocolParameters;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import org.junit.jupiter.api.Test;

import static io.github.runlaideng.tokencore.cardano.CardanoAdaPayment.Network.MAINNET;
import static io.github.runlaideng.tokencore.cardano.CardanoAdaPayment.Network.TESTNET;
import static org.junit.jupiter.api.Assertions.*;

class CardanoAssetPaymentTest {
    private static final String FIRST = "55".repeat(32), SECOND = "aa".repeat(32);
    private static final String P1 = "11".repeat(28), P2 = "22".repeat(28), LONG_NAME = "ff".repeat(32);
    private static final AssetId A = new AssetId(P1,"ff"), B = new AssetId(P1,"0102"),
            C = new AssetId(P2,"ff"), D = new AssetId(P2,""), E = new AssetId(P2,LONG_NAME),
            F = new AssetId(P1,""), G = new AssetId(P1,LONG_NAME);
    private static final BigInteger MAX = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    private static final long EXPIRY = 179_000_001, FEE = 250_000;
    private static final ProtocolParameters PARAMS = new ProtocolParameters(4310,44,155381,5000,16384);
    private static final Properties VECTORS = fixture();

    @Test
    void mixedPoliciesBinaryNamesUint64AndIncidentalTokensMatchIndependentSdk() {
        List<Input> inputs = mixedInputs();
        Map<AssetId, BigInteger> requested = new LinkedHashMap<>();
        requested.put(C,bn(7)); requested.put(D,MAX); requested.put(A,bn(9));
        CardanoAssetPayment pay = payment("mixed", TESTNET, inputs, new Amount(5_000_000, requested), FEE, PARAMS);
        assertEquals(Map.of(A,bn(6),B,bn(2),C,bn(3),E,bn(1)), pay.getChange().getAssets());
        assertEquals(11_750_000,pay.getChange().getLovelace());

        // Neither changing caller-held containers nor changing input order can alter what is signed.
        List<Input> reversed = List.of(inputs.get(1),inputs.get(0));
        var reordered = payment("mixed", TESTNET, reversed, new Amount(5_000_000,requested), FEE,PARAMS);
        inputs.clear(); requested.clear();
        assertThrows(UnsupportedOperationException.class, () -> pay.getChange().getAssets().clear());
        assertVector("mixed", TESTNET, pay);
        assertVector("mixed", TESTNET, reordered);
    }

    @Test
    void exactSpendAndAdaOnlyChangeMatchIndependentSdk() {
        String sender = value("all","sender");
        var all = payment("all", MAINNET, List.of(input(FIRST,0,sender,4_250_000,Map.of(F,bn(1),G,bn(3)))),
                new Amount(4_000_000, Map.of(F,bn(1),G,bn(3))), FEE, PARAMS);
        assertNull(all.getChange());
        assertVector("all", MAINNET, all);
        var adaChange = payment("adaChange", TESTNET,
                List.of(input(FIRST,0,value("adaChange","sender"),6_250_000,Map.of(F,bn(1)))),
                new Amount(4_000_000,Map.of(F,bn(1))), FEE, PARAMS);
        assertEquals(2_000_000,adaChange.getChange().getLovelace());
        assertTrue(adaChange.getChange().getAssets().isEmpty());
        assertVector("adaChange", TESTNET, adaChange);
    }

    @Test
    void rejectsWrongNetworkSignerInputOwnershipDuplicateAndInsufficientFunds() {
        var pay = payment("mixed",TESTNET,mixedInputs(),mixedPayment(),FEE,PARAMS);
        assertThrows(IllegalArgumentException.class,()->pay.sign(MAINNET,seed(31)));
        assertThrows(IllegalArgumentException.class,()->pay.sign(TESTNET,seed(32)));
        assertThrows(IllegalArgumentException.class,()->pay.sign(TESTNET,new byte[31]));
        assertThrows(IllegalArgumentException.class,()->payment("mixed",MAINNET,mixedInputs(),mixedPayment(),FEE,PARAMS));
        var first = mixedInputs().get(0);
        assertThrows(IllegalArgumentException.class,
                ()->payment("mixed",TESTNET,List.of(first,first),mixedPayment(),FEE,PARAMS));
        var alias = input(SECOND.toUpperCase(),1,value("mixed","sender"),10_000_000,Map.of());
        assertThrows(IllegalArgumentException.class,
                ()->payment("mixed",TESTNET,List.of(first,alias),mixedPayment(),FEE,PARAMS));
        assertThrows(IllegalArgumentException.class,()->payment("mixed",TESTNET,
                List.of(input(FIRST,0,value("mixed","recipient"),20_000_000,Map.of(A,bn(10)))),
                mixedPayment(),FEE,PARAMS));
        assertThrows(IllegalArgumentException.class,()->payment("mixed",TESTNET,mixedInputs(),
                new Amount(17_000_000,Map.of(A,bn(1))),FEE,PARAMS));
        assertThrows(IllegalArgumentException.class,()->payment("mixed",TESTNET,mixedInputs(),
                new Amount(5_000_000,Map.of(A,bn(16))),FEE,PARAMS));
        // Same asset name under a different policy is NEVER an interchangeable balance.
        assertThrows(IllegalArgumentException.class,()->payment("mixed",TESTNET,List.of(
                input(FIRST,0,value("mixed","sender"),17_000_000,Map.of(A,bn(20)))),
                new Amount(5_000_000,Map.of(C,bn(1))),FEE,PARAMS));
    }

    @Test
    void minimumAdaAndFeeUseSdkBoundariesAndNeverBurnChange() {
        long minAda = Long.parseLong(value("mixed","minAda"));
        Map<AssetId,BigInteger> assets = mixedPayment().getAssets();
        payment("mixed",TESTNET,mixedInputs(),new Amount(minAda,assets),FEE,PARAMS).sign(TESTNET,seed(31));
        assertThrows(IllegalArgumentException.class,()->payment("mixed",TESTNET,mixedInputs(),
                new Amount(minAda-1,assets),FEE,PARAMS));
        long minChangeAda = Long.parseLong(value("mixed","changeMinAda"));
        payment("mixed",TESTNET,mixedInputs(),new Amount(17_000_000-FEE-minChangeAda,assets),FEE,PARAMS)
                .sign(TESTNET,seed(31));
        assertThrows(IllegalArgumentException.class,()->payment("mixed",TESTNET,mixedInputs(),
                new Amount(17_000_000-FEE-minChangeAda+1,assets),FEE,PARAMS));
        assertThrows(IllegalArgumentException.class,()->payment("mixed",TESTNET,mixedInputs(),
                new Amount(17_000_000-FEE,assets),FEE,PARAMS));
        long minFee = Long.parseLong(value("mixed","minFee"));
        payment("mixed",TESTNET,mixedInputs(),mixedPayment(),minFee,PARAMS).sign(TESTNET,seed(31));
        var underfee = payment("mixed",TESTNET,mixedInputs(),mixedPayment(),minFee-1,PARAMS);
        assertThrows(IllegalArgumentException.class,()->underfee.sign(TESTNET,seed(31)));
        var noTinyAdaChange = input(FIRST,0,value("adaChange","sender"),4_250_001,Map.of(F,bn(1)));
        assertThrows(IllegalArgumentException.class,()->payment("adaChange",TESTNET,List.of(noTinyAdaChange),
                new Amount(4_000_000,Map.of(F,bn(1))),FEE,PARAMS));
    }

    @Test
    void rejectsInvalidUnitsAssetIdentitiesAndNormalizationCollisions() {
        assertEquals(A,new AssetId(P1.toUpperCase(),"FF"));
        assertEquals(A.hashCode(),new AssetId(P1.toUpperCase(),"FF").hashCode());
        assertNotEquals(A,C);
        assertThrows(IllegalArgumentException.class,()->new AssetId(P1,"0"));
        assertThrows(IllegalArgumentException.class,()->new AssetId(P1,"gg"));
        assertThrows(IllegalArgumentException.class,()->new AssetId(P1,"00".repeat(33)));
        assertThrows(IllegalArgumentException.class,()->new AssetId("11",""));
        assertThrows(IllegalArgumentException.class,()->new Amount(4_000_000,Map.of(A,bn(0))));
        assertThrows(IllegalArgumentException.class,()->new Amount(4_000_000,Map.of(A,bn(-1))));
        assertThrows(IllegalArgumentException.class,()->new Amount(4_000_000,Map.of(A,MAX.add(BigInteger.ONE))));
        var ambiguous = new IdentityHashMap<AssetId,BigInteger>();
        ambiguous.put(A,bn(1)); ambiguous.put(new AssetId(P1,"FF"),bn(1));
        assertThrows(IllegalArgumentException.class,()->new Amount(4_000_000,ambiguous));
        assertThrows(IllegalArgumentException.class,()->new Amount(0,Map.of(A,bn(1))));
        assertThrows(IllegalArgumentException.class,()->payment("mixed",TESTNET,mixedInputs(),
                new Amount(5_000_000, Map.of()),FEE,PARAMS));
        assertThrows(IllegalArgumentException.class,()->payment("mixed",TESTNET,List.of(
                input(FIRST,0,value("mixed","sender"),10_000_000,Map.of(A,MAX)),
                input(SECOND,0,value("mixed","sender"),7_000_000,Map.of(A,bn(2)))),
                new Amount(5_000_000,Map.of(A,bn(1))),FEE,PARAMS));
    }

    @Test
    void enforcesReviewedSerializationLimitsAndRejectsExcessiveAssetCount() {
        int txSize = value("mixed","hex").length()/2;
        payment("mixed",TESTNET,mixedInputs(),mixedPayment(),FEE,
                new ProtocolParameters(4310,44,155381,150,txSize)).sign(TESTNET,seed(31));
        var restricted = payment("mixed",TESTNET,mixedInputs(),mixedPayment(),FEE,
                new ProtocolParameters(4310,44,155381,150,txSize-1));
        assertThrows(IllegalArgumentException.class,()->restricted.sign(TESTNET,seed(31)));
        int firstValueSize = value("mixed","valueHex").length()/2;
        assertThrows(IllegalArgumentException.class,()->payment("mixed",TESTNET,mixedInputs(),
                mixedPayment(),FEE,new ProtocolParameters(4310,44,155381,firstValueSize-1,16384)));
        assertThrows(IllegalArgumentException.class,()->new ProtocolParameters(0,44,155381,5000,16384));
        Map<AssetId,BigInteger> large = new HashMap<>();
        for (int i=0;i<65;i++) large.put(new AssetId(P1,String.format("%02x",i)),bn(1));
        assertThrows(IllegalArgumentException.class,()->new Amount(10_000_000,large));
    }

    private static List<Input> mixedInputs() {
        String sender = value("mixed","sender");
        return new ArrayList<>(List.of(
                input(SECOND,1,sender,10_000_000,Map.of(A,bn(8),C,bn(10),D,MAX)),
                input(FIRST,4,sender,7_000_000,Map.of(A,bn(7),B,bn(2),E,bn(1)))));
    }
    private static Amount mixedPayment() { return new Amount(5_000_000,Map.of(A,bn(9),C,bn(7),D,MAX)); }
    private static Input input(String hash,int index,String address,long ada,Map<AssetId,BigInteger> assets) {
        return new Input(hash,index,address,new Amount(ada,assets));
    }
    private static CardanoAssetPayment payment(String label,Network net,List<Input> inputs,
            Amount amount,long fee,ProtocolParameters params) {
        return new CardanoAssetPayment(net,inputs,value(label,"sender"),value(label,"recipient"),amount,fee,EXPIRY,params);
    }
    private static void assertVector(String label,Network network,CardanoAssetPayment payment) {
        byte[] key = seed(31);
        var result = payment.sign(network,key);
        assertEquals(value(label,"hex"),result.getCborHex());
        assertEquals(value(label,"id"),result.getTransactionId());
        assertArrayEquals(seed(31),key);
    }
    private static BigInteger bn(long n) { return BigInteger.valueOf(n); }
    private static byte[] seed(int n) { byte[] bytes=new byte[32];Arrays.fill(bytes,(byte)n);return bytes; }
    private static String value(String label,String field) { return VECTORS.getProperty(label+"."+field); }
    private static Properties fixture() {
        try (InputStream in = CardanoAssetPaymentTest.class.getResourceAsStream("/cardano-asset-payment.properties")) {
            Properties p = new Properties(); p.load(in); return p;
        } catch(IOException e) { throw new IllegalStateException(e); }
    }
}
