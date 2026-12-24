package org.consenlabs.tokencore.wallet;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.foundation.crypto.Crypto;
import org.consenlabs.tokencore.wallet.keystore.V3Keystore;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.model.TokenException;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/** Cross-artifact driver: create real old-package public fixtures, then verify rotation with new package. */
public final class RawHistoricalRotationDriver {
    static final ObjectMapper JSON = new ObjectMapper();
    static final String OLD = "public-synthetic-old", NEW = "public-synthetic-new-密";
    static String field(JsonNode f,String n) { return f.path(n).asText(); }
    static void require(boolean result,String message) { if (!result) throw new AssertionError(message); }
    static void storage(Path dir) throws Exception {
        Files.createDirectories(dir);
        WalletManager.clearKeystoreMap();
        WalletManager.storage=()->dir.toFile();
    }
    static Metadata metadata(JsonNode f) {
        Metadata m=new Metadata(field(f,"chain"),field(f,"network"),field(f,"label"),"public hint",
                f.path("nested").asBoolean()?Metadata.P2WPKH:Metadata.NONE);
        m.setSource(f.path("wif").asBoolean()?Metadata.FROM_WIF:Metadata.FROM_PRIVATE);
        m.setTimestamp(1546300800L);
        m.setBackup(Arrays.asList("synthetic-backup"));
        return m;
    }
    static V3Keystore make(JsonNode f,String password) {
        V3Keystore wallet=V3Keystore.create(metadata(f),password,field(f,"key"));
        require(field(f,"address").equals(wallet.getAddress()),"independent original address: "+field(f,"label"));
        wallet.setAddress(field(f,"stored"));
        wallet.setVersion(f.path("version").asInt());
        if (field(f,"label").equals("eth-v1-scrypt")) {
            wallet.setCrypto(Crypto.createSCryptCrypto(password,expectedKey(f)));
        }
        return wallet;
    }
    static byte[] expectedKey(JsonNode f) {
        return f.path("wif").asBoolean()?field(f,"key").getBytes(StandardCharsets.UTF_8)
                :NumericUtil.hexToBytes(field(f,"key"));
    }
    static void create(JsonNode values,Path dir) throws Exception {
        storage(dir);
        ArrayNode manifest=JSON.createArrayNode();
        for(JsonNode f:values.path("vectors")) {
            V3Keystore wallet=make(f,OLD);
            WalletManager.createWallet(wallet);
            ObjectNode row=manifest.addObject();
            row.put("id",wallet.getId());
            row.put("label",field(f,"label"));
        }
        JSON.writeValue(dir.resolve("manifest.json").toFile(),manifest);
        System.out.println("Created "+manifest.size()+" actual old-package synthetic raw records");
    }
    static void verify(JsonNode values,Path dir) throws Exception {
        storage(dir);
        JsonNode manifest=JSON.readTree(dir.resolve("manifest.json").toFile());
        WalletManager.scanWallets();
        require(WalletManager.getKeyMap().size()==manifest.size(),"all historical records loaded");
        for(JsonNode row:manifest) {
            JsonNode f=null;
            for(JsonNode v:values.path("vectors")) if(field(v,"label").equals(field(row,"label"))) f=v;
            require(f!=null,"known fixture");
            String id=field(row,"id"), label=field(row,"label");
            Path path=WalletManager.generateWalletFile(id).toPath();
            byte[] previous=Files.readAllBytes(path);
            ObjectNode before=(ObjectNode)JSON.readTree(previous);
            Wallet old=WalletManager.mustFindWalletById(id);
            require(field(f,"stored").equals(old.getAddress())&&Arrays.equals(expectedKey(f),old.decryptMainKey(OLD)),"historical original "+label);
            try {
                WalletManager.changePassword(id,"wrong-synthetic-password",NEW);
                throw new AssertionError("wrong password was accepted");
            } catch(TokenException expected) {
                require(Arrays.equals(previous,Files.readAllBytes(path)),"wrong password preserved file "+label);
            }
            WalletManager.changePassword(id,OLD,NEW);
            WalletManager.scanWallets();
            Wallet current=WalletManager.mustFindWalletById(id);
            require(WalletManager.getKeyMap().size()==manifest.size()&&id.equals(current.getId()),"same set of IDs "+label);
            require(field(f,"stored").equals(current.getAddress())&&Arrays.equals(expectedKey(f),current.decryptMainKey(NEW)),"unchanged address and key "+label);
            require(current.getKeystore().verifyPassword(NEW)&&!current.getKeystore().verifyPassword(OLD),"passwords "+label);
            ObjectNode after=(ObjectNode)JSON.readTree(Files.readAllBytes(path));
            require(!before.path("crypto").equals(after.path("crypto")),"fresh encrypted key "+label);
            before.remove("crypto");after.remove("crypto");
            require(before.equals(after),"unchanged known historical metadata/version "+label);
        }
        System.out.println(manifest.size()+"/"+manifest.size()+" actual synthetic raw files passed exact ID/key/address/version/metadata, wrong-password preservation and independent address vectors");
    }
    public static void main(String[] args) throws Exception {
        JsonNode values=JSON.readTree(new File(args[1]));
        Path dir=new File(args[2]).toPath();
        if("create".equals(args[0])) create(values,dir); else verify(values,dir);
    }
}
