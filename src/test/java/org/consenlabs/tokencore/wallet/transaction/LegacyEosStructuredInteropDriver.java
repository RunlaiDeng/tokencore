package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.eblock.eos4j.OfflineSign;
import io.eblock.eos4j.api.vo.SignParam;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.keystore.EOSKeystore;

import java.io.File;
import java.util.Collections;
import java.util.Date;
import java.util.List;

/** Synthetic fixture-only structured calls, nonexistent chain IDs, never broadcast. */
public final class LegacyEosStructuredInteropDriver {
    private static final ObjectMapper JSON=new ObjectMapper();
    static SignParam parameters(JsonNode f) {
        SignParam p=new SignParam();
        p.setChainId(f.path("chainId").asText());
        p.setHeadBlockTime(new Date(f.path("headMillis").asLong()));
        p.setExp(f.path("expirySeconds").asLong());
        p.setLastIrreversibleBlockNum(f.path("lastBlock").asLong());
        p.setRefBlockPrefix(f.path("refPrefix").asLong());
        return p;
    }
    static final class FixtureWallet extends Wallet {
        final byte[] key;
        final String pub;
        byte[] decrypted;
        int reads;
        FixtureWallet(byte[] secret) {
            this(secret,EOSKey.privateToPublicKey(secret));
        }
        FixtureWallet(byte[] secret, String label) {
            super(new EOSKeystore());
            key=secret.clone();
            pub=label;
        }
        @Override public List<EOSKeystore.KeyPathPrivate> getKeyPathPrivates(){
            EOSKeystore.KeyPathPrivate record=new EOSKeystore.KeyPathPrivate();
            record.setPublicKey(pub);
            return Collections.singletonList(record);
        }
        @Override public byte[] decryptPrvKeyFor(String label,String password){
            if(!pub.equals(label)||!"fixture-only".equals(password))throw new AssertionError("Unexpected key lookup");
            reads++;
            decrypted=key.clone();
            return decrypted;
        }
    }
    static TxSignResult wrapper(JsonNode f, Wallet wallet) {
        SignParam p=parameters(f);
        if("transfer".equals(f.path("type").asText())){
            return new EOSTransaction(p,f.path("contract").asText(),f.path("creator").asText(),
                    f.path("receiver").asText(),f.path("quantity").asText(),f.path("memo").asText())
                    .signTransaction("fixture-only",wallet);
        }
        return new EOSCreateAccount(p,f.path("creator").asText(),f.path("newAccount").asText(),
                f.path("newKey").asText(),f.path("buyRam").asLong())
                .signTransaction(f.path("chainId").asText(),"fixture-only",wallet);
    }
    static String oldSdk(JsonNode f, byte[] secret) throws Exception {
        SignParam p=parameters(f);
        String wif=EOSKey.fromPrivate(secret).toBase58();
        OfflineSign s=new OfflineSign();
        if("transfer".equals(f.path("type").asText())){
            return s.transfer(p,wif,f.path("contract").asText(),f.path("creator").asText(),
                    f.path("receiver").asText(),f.path("quantity").asText(),f.path("memo").asText());
        }
        return s.createAccount(p,wif,f.path("creator").asText(),f.path("newAccount").asText(),
                f.path("newKey").asText(),f.path("newKey").asText(),f.path("buyRam").asLong());
    }
    public static void main(String[] args) throws Exception {
        JsonNode cases=JSON.readTree(new File(args[0]));
        ObjectNode record=JSON.createObjectNode();
        for(JsonNode f:cases){
            ObjectNode result=record.putObject(f.path("id").asText());
            byte[] secret=NumericUtil.hexToBytes(f.path("secret").asText());
            try {
                if("old-sdk".equals(args[1])) {
                    result.set("request",JSON.readTree(oldSdk(f,secret)));
                } else {
                    FixtureWallet w=new FixtureWallet(secret);
                    TxSignResult out=wrapper(f,w);
                    result.put("txHash",out.getTxHash());
                    result.put("keyReads",w.reads);
                    result.put("decryptedCleared",java.util.Arrays.equals(w.decrypted,new byte[32]));
                    result.set("request",JSON.readTree(out.getSignedTx()));
                }
                result.put("status","ok");
            } catch(RuntimeException failure){
                result.put("status","error");
                result.put("exception",failure.getClass().getSimpleName());
            }
        }
        System.out.println(JSON.writerWithDefaultPrettyPrinter().writeValueAsString(record));
    }
}
