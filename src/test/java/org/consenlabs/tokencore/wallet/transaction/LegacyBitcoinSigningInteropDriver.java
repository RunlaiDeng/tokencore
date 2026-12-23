package org.consenlabs.tokencore.wallet.transaction;

import org.bitcoinj.core.Address;
import org.bitcoinj.core.ECKey;
import org.bitcoinj.core.NetworkParameters;
import org.bitcoinj.crypto.ChildNumber;
import org.bitcoinj.crypto.DeterministicKey;
import org.bitcoinj.crypto.HDKeyDerivation;
import org.bitcoinj.params.TestNet3Params;
import org.bitcoinj.script.ScriptBuilder;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.address.SegWitBitcoinAddressCreator;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.model.MultiTo;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/** Public synthetic testnet-only keys and nonexistent outpoints. Never broadcast. */
public final class LegacyBitcoinSigningInteropDriver {
    private static final NetworkParameters NET = TestNet3Params.get();
    private static final String PASSWORD = "synthetic-only";
    private static final String TO = ECKey.fromPrivate(BigInteger.valueOf(13)).toAddress(NET).toBase58();
    private static final ECKey FIRST = ECKey.fromPrivate(BigInteger.valueOf(7));
    private static final ECKey SECOND = ECKey.fromPrivate(BigInteger.valueOf(11));

    private static String address(ECKey key, boolean nested) {
        return nested ? new SegWitBitcoinAddressCreator(NET).fromPrivateKey(key).toBase58() : key.toAddress(NET).toBase58();
    }
    private static Wallet wif(ECKey key, boolean nested) {
        final Metadata m = new Metadata();
        m.setChainType(ChainType.BITCOIN);
        m.setNetwork("TESTNET");
        m.setSource(Metadata.FROM_WIF);
        return new Wallet(null) {
            @Override public Metadata getMetadata() { return m; }
            @Override public String getAddress() { return address(key,nested); }
            @Override public String exportPrivateKey(String password) {
                if (!PASSWORD.equals(password)) throw new IllegalArgumentException();
                return key.getPrivateKeyAsWiF(NET);
            }
        };
    }
    private static Wallet hd(DeterministicKey root, ECKey key) {
        final Metadata m = new Metadata();
        m.setChainType(ChainType.BITCOIN);
        m.setNetwork("TESTNET");
        m.setSource(Metadata.FROM_MNEMONIC);
        return new Wallet(null) {
            @Override public Metadata getMetadata() { return m; }
            @Override public String getAddress() { return address(key,false); }
            @Override public byte[] decryptMainKey(String password) {
                if (!PASSWORD.equals(password)) throw new IllegalArgumentException();
                return root.serializePrivB58(NET).getBytes(StandardCharsets.UTF_8);
            }
        };
    }
    private static BitcoinTransaction.UTXO utxo(ECKey key, boolean nested, int n, long amount) {
        String addr=address(key,nested);
        return new BitcoinTransaction.UTXO(String.format("%064x",n),n,amount,addr,
            NumericUtil.bytesToHex(ScriptBuilder.createOutputScript(Address.fromBase58(NET,addr)).getProgram()),"0/0",0xffffffffL);
    }
    private static ArrayList<BitcoinTransaction.UTXO> inputs(BitcoinTransaction.UTXO... u) {
        return new ArrayList<>(Arrays.asList(u));
    }
    private static BitcoinTransaction basic(BitcoinTransaction.UTXO... u) {
        return new BitcoinTransaction(TO,0,4000,500,inputs(u));
    }
    public static Map<String,TxSignResult> signed() {
        Map<String,TxSignResult> out=new LinkedHashMap<>();
        Wallet first=wif(FIRST,false), second=wif(SECOND,false), nested=wif(FIRST,true);
        out.put("legacy-compressed",basic(utxo(FIRST,false,1,22000)).signTransaction("BTC",PASSWORD,first));
        ECKey uncompressed=ECKey.fromPrivate(BigInteger.valueOf(7),false);
        out.put("legacy-uncompressed",basic(utxo(uncompressed,false,2,22000)).signTransaction("BTC",PASSWORD,wif(uncompressed,false)));
        out.put("omni",basic(utxo(FIRST,false,3,22000)).signUsdtTransaction("BTC",PASSWORD,first));
        byte[] seed=new byte[32]; Arrays.fill(seed,(byte)0x23);
        DeterministicKey root=HDKeyDerivation.createMasterPrivateKey(seed);
        ECKey derived=HDKeyDerivation.deriveChildKey(HDKeyDerivation.deriveChildKey(root,ChildNumber.ZERO),ChildNumber.ZERO);
        out.put("omni-collect",basic(utxo(derived,false,4,22000)).signUsdtCollectTransaction("BTC",PASSWORD,hd(root,derived),second,
            Collections.singletonList(utxo(SECOND,false,5,7000))));
        out.put("nested-segwit-omni",basic(utxo(FIRST,true,6,22000)).signUsdtSegWitTransaction("BTC",PASSWORD,nested));
        out.put("nested-segwit",basic(utxo(FIRST,true,7,22000)).signSegWitTransaction("BTC",PASSWORD,nested));
        out.put("multi-wallet",new BitcoinTransaction(Arrays.asList(new MultiTo(TO,4000),new MultiTo(address(SECOND,false),5000)),0,500,
            inputs(utxo(FIRST,false,8,22000),utxo(SECOND,false,9,7000))).signMultiTransaction("BTC",PASSWORD,Arrays.asList(first,second)));
        return out;
    }
    public static void main(String[] args) {
        signed().forEach((label,tx)->System.out.println(label+"\t"+tx.getSignedTx()+"\t"+tx.getTxHash()+"\t"+tx.getWtxID()));
    }
}
