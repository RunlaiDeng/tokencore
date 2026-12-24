package org.consenlabs.tokencore.wallet;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.keystore.*;
import org.consenlabs.tokencore.wallet.model.Metadata;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

public final class HistoricalBackupDriver {
    static final ObjectMapper JSON=new ObjectMapper();
    static final String OLD="published-fixture-old",NEW="published-fixture-new";
    static void check(boolean ok,String name){if(!ok)throw new AssertionError(name);}
    static String str(JsonNode f,String key){return f.path(key).asText();}
    static Metadata metadata(String chain,String net,String segwit){
        Metadata m=new Metadata(chain,net.toUpperCase(Locale.ROOT),"public fixture","");
        m.setSource(Metadata.FROM_MNEMONIC);m.setSegWit(segwit);return m;
    }
    static IMTKeystore make(JsonNode f,List<String> words,boolean hd,String password){
        if(hd)return HDMnemonicKeystore.create(metadata("BITCOIN",str(f,"network"),f.path("nested").asBoolean()?Metadata.P2WPKH:Metadata.NONE),password,words,str(f,"path"));
        return V3MnemonicKeystore.create(metadata(str(f,"chain"),"MAINNET",Metadata.NONE),password,words,str(f,"path"));
    }
    static void storage(Path dir) throws Exception {
        Files.createDirectories(dir);WalletManager.storage=()->dir.toFile();WalletManager.clearKeystoreMap();
    }
    static void create(JsonNode fixtures,Path dir) throws Exception {
        storage(dir);
        List<String> words=Arrays.asList(str(fixtures,"mnemonic").split(" "));
        ArrayNode manifest=JSON.createArrayNode();
        for(String group:new String[]{"hd","v3"}){
            boolean hd=group.equals("hd");int i=0;
            for(JsonNode f:fixtures.path(group)){
                IMTKeystore store=make(f,words,hd,OLD);WalletManager.createWallet(store);
                ObjectNode row=manifest.addObject();row.put("group",group);row.put("index",i++);row.put("id",store.getId());row.put("address",store.getAddress());
            }
        }
        JSON.writeValue(dir.resolve("manifest.json").toFile(),manifest);
        System.out.println("Created 7 synthetic encrypted legacy backup records");
    }

    static void expected(Wallet w,JsonNode f,String address,String password,boolean hd) throws Exception {
        check(address.equals(w.getAddress()),"historical address");
        byte[] actual=w.decryptMainKey(password);
        if(hd){
            check(str(f,"xprv").equals(new String(actual,StandardCharsets.UTF_8)),"historical primary xprv");
            check(str(f,"xpub").equals(((HDMnemonicKeystore)w.getKeystore()).getXpub()),"historical xpub");
            for(int i:new int[]{0,1,7})check(f.path("addresses").path(Integer.toString(i)).asText().equals(w.newReceiveAddress(i)),"historical receive index "+i);
        }else{
            check(str(f,"key").equals(NumericUtil.bytesToHex(actual)),"historical scalar");
            if(!str(f,"address").isEmpty())check(str(f,"address").equals(address),"independent EVM address");
        }
        Arrays.fill(actual,(byte)0);
    }

    static void verify(JsonNode fixtures,Path dir) throws Exception {
        storage(dir);JsonNode manifest=JSON.readTree(dir.resolve("manifest.json").toFile());
        WalletManager.scanWallets();check(WalletManager.getKeyMap().size()==7,"scan legacy records");
        for(JsonNode row:manifest){
            String id=str(row,"id"), group=str(row,"group");boolean hd=group.equals("hd");
            JsonNode f=fixtures.path(group).get(row.path("index").asInt());
            Wallet before=WalletManager.mustFindWalletById(id);expected(before,f,str(row,"address"),OLD,hd);
            File file=WalletManager.generateWalletFile(id);byte[] original=Files.readAllBytes(file.toPath());
            try{WalletManager.changePassword(id,"wrong-fixture-password",NEW);throw new AssertionError("Wrong password");}
            catch(org.consenlabs.tokencore.wallet.model.TokenException e){check(Arrays.equals(original,Files.readAllBytes(file.toPath())),"wrong password unchanged");}
            WalletManager.changePassword(id,OLD,NEW);
            check(!Arrays.equals(original,Files.readAllBytes(file.toPath())),"normal re-encrypted same file");
            WalletManager.scanWallets();check(WalletManager.getKeyMap().size()==7,"no lost wallet");
            Wallet after=WalletManager.mustFindWalletById(id);
            check(id.equals(after.getId())&&after.getKeystore().verifyPassword(NEW)&&!after.getKeystore().verifyPassword(OLD),"old/new password and exact original id");
            expected(after,f,str(row,"address"),NEW,hd);
            check(str(fixtures,"mnemonic").equals(WalletManager.exportMnemonic(id,NEW).getMnemonic()),"same historical backup");
        }
        System.out.println("7/7 actual historical files scanned, re-encrypted (same ID/key/address), rescanned and verified");
    }

    static ObjectNode duplicate(JsonNode fixtures,Path dir,boolean hd) throws Exception {
        storage(dir);List<String> words=Arrays.asList(str(fixtures,"mnemonic").split(" "));
        JsonNode f=hd?fixtures.path("hd").get(2):fixtures.path("v3").get(0);
        IMTKeystore a=make(f,words,hd,OLD+"-A"),b=make(f,words,hd,OLD+"-B");
        WalletManager.createWallet(a);WalletManager.createWallet(b);
        WalletManager.scanWallets();check(WalletManager.getKeyMap().size()==2,"two historical valid same-address files scanned");
        String address=a.getAddress();check(address.equals(b.getAddress()),"same public account address");
        Wallet selected=WalletManager.findWalletByAddress(a.getMetadata().getChainType(),address);
        String otherId=selected.getId(),targetId=otherId.equals(a.getId())?b.getId():a.getId();
        String otherPass=otherId.equals(a.getId())?OLD+"-A":OLD+"-B";
        String targetPass=targetId.equals(a.getId())?OLD+"-A":OLD+"-B";
        byte[] targetBefore=Files.readAllBytes(WalletManager.generateWalletFile(targetId).toPath());
        byte[] otherBefore=Files.readAllBytes(WalletManager.generateWalletFile(otherId).toPath());
        WalletManager.changePassword(targetId,targetPass,NEW);
        WalletManager.scanWallets();check(WalletManager.getKeyMap().size()==2,"both record ids still exist");
        ObjectNode o=JSON.createObjectNode();
        o.put("targetFileChanged",!Arrays.equals(targetBefore,Files.readAllBytes(WalletManager.generateWalletFile(targetId).toPath())));
        o.put("otherFileChanged",!Arrays.equals(otherBefore,Files.readAllBytes(WalletManager.generateWalletFile(otherId).toPath())));
        Wallet target=WalletManager.mustFindWalletById(targetId),other=WalletManager.mustFindWalletById(otherId);
        o.put("targetNewPassword",target.getKeystore().verifyPassword(NEW));
        o.put("targetOldPassword",target.getKeystore().verifyPassword(targetPass));
        o.put("otherOldPassword",other.getKeystore().verifyPassword(otherPass));
        o.put("otherNewPassword",other.getKeystore().verifyPassword(NEW));
        return o;
    }

    static ObjectNode misnamed(JsonNode fixtures,Path dir,boolean hd) throws Exception {
        // Simulate two legitimate historical backup files copied under each
        // other's names. The scan uses the contained ID, not the filename.
        storage(dir);List<String> words=Arrays.asList(str(fixtures,"mnemonic").split(" "));
        JsonNode f=hd?fixtures.path("hd").get(2):fixtures.path("v3").get(0);
        IMTKeystore a=make(f,words,hd,OLD+"-A"),b=make(f,words,hd,OLD+"-B");
        WalletManager.createWallet(a);WalletManager.createWallet(b);
        Path one=WalletManager.generateWalletFile(a.getId()).toPath(),two=WalletManager.generateWalletFile(b.getId()).toPath();
        Path temp=dir.resolve("synthetic-filename-swap");
        Files.move(one,temp);Files.move(two,one);Files.move(temp,two);
        byte[] oneBefore=Files.readAllBytes(one),twoBefore=Files.readAllBytes(two);
        WalletManager.scanWallets();check(WalletManager.getKeyMap().size()==2,"misnamed historical backup IDs scanned");
        ObjectNode result=JSON.createObjectNode();
        try{ WalletManager.changePassword(a.getId(),OLD+"-A",NEW);result.put("accepted",true); }
        catch(org.consenlabs.tokencore.wallet.model.TokenException e){
            result.put("accepted",false);result.put("exception",e.getClass().getSimpleName());
        }
        result.put("firstFileChanged",!Arrays.equals(oneBefore,Files.readAllBytes(one)));
        result.put("secondFileChanged",!Arrays.equals(twoBefore,Files.readAllBytes(two)));
        WalletManager.scanWallets();
        result.put("recordCount",WalletManager.getKeyMap().size());
        if(WalletManager.getKeyMap().size()==2){
            result.put("originalPasswordsValid",WalletManager.mustFindWalletById(a.getId()).getKeystore().verifyPassword(OLD+"-A")&&
                    WalletManager.mustFindWalletById(b.getId()).getKeystore().verifyPassword(OLD+"-B"));
        }
        return result;
    }
    public static void main(String[] args) throws Exception {
        JsonNode data=JSON.readTree(new File(args[1]));Path dir=new File(args[2]).toPath();
        if(args[0].equals("create"))create(data,dir);
        else if(args[0].equals("verify"))verify(data,dir);
        else {
            ObjectNode result=JSON.createObjectNode();
            result.set("HD duplicate",duplicate(data,dir.resolve("hd"),true));
            result.set("V3Mnemonic duplicate",duplicate(data,dir.resolve("v3"),false));
            result.set("HD misnamed",misnamed(data,dir.resolve("hd-misnamed"),true));
            result.set("V3Mnemonic misnamed",misnamed(data,dir.resolve("v3-misnamed"),false));
            System.out.println(JSON.writerWithDefaultPrettyPrinter().writeValueAsString(result));
        }
    }
}
