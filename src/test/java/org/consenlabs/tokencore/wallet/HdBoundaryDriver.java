package org.consenlabs.tokencore.wallet;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.keystore.*;
import org.consenlabs.tokencore.wallet.model.Metadata;
import java.io.File;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

public final class HdBoundaryDriver {
    private static final String OLD="public-fixture-old", NEW="public-fixture-new";
    private static final ObjectMapper JSON=new ObjectMapper();
    static void check(boolean ok,String name) { if(!ok) throw new AssertionError(name); }
    static String utf(byte[] v) { return new String(v,StandardCharsets.UTF_8); }
    static String value(JsonNode node,String field){return node.path(field).asText();}
    static Metadata meta(String chain,String network,String segwit){
        Metadata m=new Metadata(chain,network.toUpperCase(Locale.ROOT),"public-fixture","");
        m.setSource(Metadata.FROM_MNEMONIC);m.setSegWit(segwit);return m;
    }
    static HDMnemonicKeystore hd(JsonNode f,List<String> words){
        return HDMnemonicKeystore.create(meta("BITCOIN",value(f,"network"),f.path("nested").asBoolean()?Metadata.P2WPKH:Metadata.NONE),OLD,words,value(f,"path"));
    }
    static V3MnemonicKeystore v3(JsonNode f,List<String> words){
        return V3MnemonicKeystore.create(meta(value(f,"chain"),"MAINNET",Metadata.NONE),OLD,words,value(f,"path"));
    }
    static void stable(IMTKeystore original, IMTKeystore changed, String label){
        check(original.getId().equals(changed.getId()),label+" ID");
        check(original.getAddress().equals(changed.getAddress()),label+" address");
        check(Arrays.equals(original.decryptCiphertext(OLD),changed.decryptCiphertext(NEW)),label+" key");
        check(original.verifyPassword(OLD)&&changed.verifyPassword(NEW)&&!changed.verifyPassword(OLD),label+" password");
    }
    static ObjectNode persistedMismatch(IMTKeystore store, String changedPath, Path dir) throws Exception {
        ObjectNode result=JSON.createObjectNode();
        WalletManager.storage=()->dir.toFile();
        WalletManager.clearKeystoreMap();
        WalletManager.createWallet(store);
        String id=store.getId(), oldAddress=store.getAddress();
        byte[] primary=store.decryptCiphertext(OLD);
        if(store instanceof HDMnemonicKeystore)((HDMnemonicKeystore)store).setMnemonicPath(changedPath);
        else ((V3MnemonicKeystore)store).setMnemonicPath(changedPath);
        File file=WalletManager.generateWalletFile(id);
        // This is a deliberately mismatched *synthetic* persisted path record,
        // not a real user wallet or a modified immutable cryptographic payload.
        WalletManager.writeToFile(store,file);
        byte[] before=Files.readAllBytes(file.toPath());
        try {
            WalletManager.changePassword(id,OLD,NEW);
            Wallet current=WalletManager.mustFindWalletById(id);
            result.put("accepted",true);
            result.put("addressChanged",!oldAddress.equals(current.getAddress()));
            result.put("keyChanged",!Arrays.equals(primary,current.decryptMainKey(NEW)));
            result.put("fileChanged",!Arrays.equals(before,Files.readAllBytes(file.toPath())));
        } catch(RuntimeException failure) {
            Wallet current=WalletManager.mustFindWalletById(id);
            result.put("accepted",false);
            result.put("exception",failure.getClass().getSimpleName());
            result.put("addressChanged",!oldAddress.equals(current.getAddress()));
            result.put("keyChanged",!Arrays.equals(primary,current.decryptMainKey(OLD)));
            result.put("fileChanged",!Arrays.equals(before,Files.readAllBytes(file.toPath())));
            result.put("oldPasswordStillValid",store.verifyPassword(OLD));
            result.put("newPasswordRejected",!store.verifyPassword(NEW));
        } finally {Arrays.fill(primary,(byte)0);WalletManager.clearKeystoreMap();}
        return result;
    }
    static void persistedNormal(IMTKeystore store,Path dir) throws Exception {
        WalletManager.storage=()->dir.toFile();
        WalletManager.clearKeystoreMap();
        WalletManager.createWallet(store);
        String id=store.getId(), oldAddress=store.getAddress();
        byte[] primary=store.decryptCiphertext(OLD);
        File file=WalletManager.generateWalletFile(id);
        byte[] before=Files.readAllBytes(file.toPath());
        try {
            try { WalletManager.changePassword(id,"not-the-fixture-password",NEW);
                throw new AssertionError("Wrong password unexpectedly accepted");
            } catch(org.consenlabs.tokencore.wallet.model.TokenException expected) {
                check(Arrays.equals(before,Files.readAllBytes(file.toPath())),"Wrong password leaves file");
            }
            WalletManager.changePassword(id,OLD,NEW);
            Wallet current=WalletManager.mustFindWalletById(id);
            check(id.equals(current.getId())&&oldAddress.equals(current.getAddress()),"Persisted ID/address stable");
            check(Arrays.equals(primary,current.decryptMainKey(NEW)),"Persisted key stable");
            check(current.getKeystore().verifyPassword(NEW)&&!current.getKeystore().verifyPassword(OLD),"Persisted password changed");
            check(!Arrays.equals(before,Files.readAllBytes(file.toPath()))&&WalletManager.getKeyMap().size()==1,"Persisted same file and one wallet");
        }finally {Arrays.fill(primary,(byte)0);WalletManager.clearKeystoreMap();}
    }
    static ObjectNode audit(JsonNode data,Path base) throws Exception {
        List<String> words=Arrays.asList(value(data,"mnemonic").split(" "));
        ObjectNode answer=JSON.createObjectNode();int n=0;
        for(JsonNode f:data.path("hd")){
            HDMnemonicKeystore store=hd(f,words);Wallet wallet=new Wallet(store);
            check(value(f,"xpub").equals(store.getXpub()),"HD xpub");
            check(value(f,"xprv").equals(utf(store.decryptCiphertext(OLD))),"HD xprv");
            check(f.path("addresses").path("0").asText().equals(wallet.getAddress()),"HD initial");
            for(int index:new int[]{0,1,7})check(f.path("addresses").path(Integer.toString(index)).asText().equals(wallet.newReceiveAddress(index)),"HD receive "+index);
            check(new BigInteger(value(f,"firstPrivate"),16).equals(new BigInteger(wallet.exportPrivateKey(OLD),16)),"HD exported first private scalar");
            HDMnemonicKeystore changed=(HDMnemonicKeystore)store.changePassword(OLD,NEW);
            stable(store,changed,"HD password rotation");
            check(store.getXpub().equals(changed.getXpub()),"HD rotation xpub");
            n++;
        }
        answer.put("normalHdCases",n);n=0;
        for(JsonNode f:data.path("v3")){
            V3MnemonicKeystore store=v3(f,words);
            check(value(f,"key").equals(NumericUtil.bytesToHex(store.decryptCiphertext(OLD))),"V3 path key");
            if(!value(f,"address").isEmpty())check(value(f,"address").equals(store.getAddress()),"EVM address");
            V3MnemonicKeystore changed=(V3MnemonicKeystore)store.changePassword(OLD,NEW);
            stable(store,changed,"V3 password rotation");
            n++;
        }
        answer.put("normalV3Cases",n);
        String paths=value(data.path("eos").get(0),"path")+","+value(data.path("eos").get(1),"path")+","+value(data.path("eos").get(2),"path");
        EOSKeystore eos=EOSKeystore.create(meta("EOS","TESTNET",Metadata.NONE),OLD,"fixtureowner",words,paths,null);
        check(eos.getKeyPathPrivates().size()==3,"EOS compound paths");
        n=0;for(JsonNode f:data.path("eos")){
            EOSKeystore.KeyPathPrivate record=eos.getKeyPathPrivates().get(n++);
            check(value(f,"path").equals(record.getPath()),"EOS path");
            check(value(f,"publicKey").equals(record.getPublicKey()),"EOS public label");
            check(value(f,"key").equals(NumericUtil.bytesToHex(eos.decryptPrivateKeyFor(record.getPublicKey(),OLD))),"EOS derived scalar");
        }
        answer.put("normalEosCases",n);n=0;
        for(JsonNode f:data.path("identities")){
            Metadata m=new Metadata();m.setNetwork(value(f,"network"));
            IdentityKeystore store=new IdentityKeystore(m,words,OLD);
            check(value(f,"xprv").equals(utf(store.decryptCiphertext(OLD))),"Identity root xprv");
            check(value(f,"identifier").equals(store.getIdentifier()),"Identity identifier");
            check(value(f,"ipfsId").equals(store.getIpfsId()),"Identity ipfs id");
            check(value(data,"mnemonic").equals(store.decryptMnemonic(OLD)),"Identity backup");
            n++;
        }
        answer.put("normalIdentityCases",n);
        JsonNode btcCase=data.path("hd").get(2),ethCase=data.path("v3").get(0),altered=data.path("altered");
        Files.createDirectories(base);
        persistedNormal(hd(btcCase,words),base.resolve("normal-hd"));
        persistedNormal(v3(ethCase,words),base.resolve("normal-v3"));
        answer.put("normalPersistedRotations",2);
        answer.set("hdPathMismatch",persistedMismatch(hd(btcCase,words),value(altered,"path"),base.resolve("hd")));
        answer.set("v3PathMismatch",persistedMismatch(v3(ethCase,words),value(altered,"evmPath"),base.resolve("v3")));
        HDMnemonicKeystore xpubMismatch=hd(btcCase,words);
        xpubMismatch.setXpub(value(altered,"xpub"));
        ObjectNode receive=answer.putObject("receiveXpubMismatch");
        try{
            String output=new Wallet(xpubMismatch).newReceiveAddress(0);
            receive.put("accepted",true);
            receive.put("addressDiffers",!output.equals(xpubMismatch.getAddress()));
            receive.put("matchesIndependentOtherAccount",output.equals(value(altered,"firstAddress")));
        }catch(RuntimeException e){receive.put("accepted",false);receive.put("exception",e.getClass().getSimpleName());}
        ObjectNode changeXpub=answer.putObject("rotationXpubMismatch");
        try{
            HDMnemonicKeystore result=(HDMnemonicKeystore)xpubMismatch.changePassword(OLD,NEW);
            changeXpub.put("accepted",true);
            changeXpub.put("xpubRewritten",!result.getXpub().equals(xpubMismatch.getXpub()));
        }catch(RuntimeException e){changeXpub.put("accepted",false);changeXpub.put("exception",e.getClass().getSimpleName());}
        return answer;
    }
    public static void main(String[] args) throws Exception {
        JsonNode data=JSON.readTree(new File(args[0]));
        System.out.println(JSON.writerWithDefaultPrettyPrinter().writeValueAsString(audit(data,new File(args[1]).toPath())));
    }
}
