package org.consenlabs.tokencore.wallet.address;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.bitcoinj.core.NetworkParameters;
import org.bitcoinj.params.MainNetParams;
import org.bitcoinj.params.TestNet3Params;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.transaction.EOSKey;
import org.consenlabs.tokencore.wallet.transaction.BitcoinTransaction;
import org.consenlabs.tokencore.wallet.transaction.TxSignResult;
import org.consenlabs.tokencore.wallet.keystore.V3Keystore;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.Wallet;
import org.bitcoinj.script.ScriptBuilder;
import org.bitcoinj.core.Address;
import java.util.ArrayList;
import java.util.Collections;
import org.consenlabs.tokencore.wallet.validators.WIFValidator;
import java.io.File;
import java.util.function.Supplier;

/** Fixed public fixture key/address observations; never use for funds or broadcast. */
public final class LegacyAddressInteropDriver {
    static void observe(ObjectNode result, String name, Supplier<String> call) {
        try { result.put(name,call.get()); }
        catch(RuntimeException error) { result.put(name,"error:"+error.getClass().getSimpleName()); }
    }
    public static ObjectNode derive(JsonNode f) {
        ObjectMapper mapper = new ObjectMapper();
        ObjectNode out=mapper.createObjectNode();
        NetworkParameters net="mainnet".equals(f.path("net").asText())?MainNetParams.get():TestNet3Params.get();
        String hex=f.path("key").asText(), wif=f.path("wif").asText(), uncompressed=f.path("uncompressedWif").asText();
        byte[] key=NumericUtil.hexToBytes(hex);
        BitcoinAddressCreator legacy=new BitcoinAddressCreator(net); SegWitBitcoinAddressCreator nested=new SegWitBitcoinAddressCreator(net);
        observe(out,"addressText",()->legacy.fromPrivateKey(hex));
        observe(out,"addressBytes",()->legacy.fromPrivateKey(key));
        observe(out,"addressWif",()->legacy.fromPrivateKey(wif));
        observe(out,"addressUncompressed",()->legacy.fromPrivateKey(uncompressed));
        observe(out,"nestedText",()->nested.fromPrivateKey(hex));
        observe(out,"nestedBytes",()->nested.fromPrivateKey(key));
        observe(out,"nestedWif",()->nested.fromPrivateKey(wif));
        observe(out,"checkWif",()->new WIFValidator(wif,net,true).validate());
        observe(out,"eosRaw",()->EOSKey.privateToPublicKey(key));
        observe(out,"eosWif",()->EOSKey.fromWIF(f.path("net").asText().equals("mainnet")?uncompressed:EOSKey.fromPrivate(key).toBase58()).getPublicKeyAsHex());
        return out;
    }
    // Only a fixed public scalar and fabricated outpoint in the testnet format.
    public static TxSignResult syntheticBoundaryPayment(JsonNode sender, JsonNode receiver) {
        NetworkParameters net=TestNet3Params.get();
        Metadata meta=new Metadata("BITCOIN","TESTNET","synthetic-fixture","");
        meta.setSource(Metadata.FROM_WIF);
        meta.setSegWit(Metadata.NONE);
        String wif=sender.path("wif").asText(), from=sender.path("address").asText();
        Wallet wallet=new Wallet(V3Keystore.create(meta,"synthetic-only",wif));
        if(!from.equals(wallet.getAddress())) throw new AssertionError("Encrypted WIF import mismatch");
        String lock=NumericUtil.bytesToHex(ScriptBuilder.createOutputScript(Address.fromBase58(net,from)).getProgram());
        String outpoint=String.join("",Collections.nCopies(32,"5a"));
        BitcoinTransaction.UTXO previous=new BitcoinTransaction.UTXO(outpoint,17,22000,from,lock,"0/0",0xffffffffL);
        return new BitcoinTransaction(receiver.path("address").asText(),0,4000,500,
                new ArrayList<>(Collections.singletonList(previous))).signTransaction("BTC","synthetic-only",wallet);
    }
    public static void main(String[] args) throws Exception {
        ObjectMapper mapper=new ObjectMapper(); ObjectNode result=mapper.createObjectNode();
        JsonNode fixtures=mapper.readTree(new File(args[0]));
        if(args.length==2 && "synthetic-payment".equals(args[1])) {
            TxSignResult tx=syntheticBoundaryPayment(fixtures.get(1),fixtures.get(3));
            result.put("signedTx",tx.getSignedTx());
            result.put("txid",tx.getTxHash());
        } else for(JsonNode f:fixtures) result.set(f.path("net").asText()+"-"+f.path("key").asText(),derive(f));
        System.out.println(mapper.writerWithDefaultPrettyPrinter().writeValueAsString(result));
    }
}
