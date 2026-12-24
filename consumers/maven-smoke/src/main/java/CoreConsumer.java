import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.google.common.collect.ImmutableList;
import io.eblock.eos4j.api.vo.SignParam;
import org.bitcoinj.crypto.ChildNumber;
import org.consenlabs.tokencore.wallet.address.BitcoinCashAddress;
import org.consenlabs.tokencore.wallet.model.BIP44Util;
import org.consenlabs.tokencore.wallet.transaction.CosmosCw20Transfer;
import org.consenlabs.tokencore.wallet.transaction.EOSCreateAccount;
import org.consenlabs.tokencore.wallet.transaction.EOSTransaction;
import org.consenlabs.tokencore.wallet.transaction.TxSignResult;
import java.math.BigInteger;
import java.io.File;
import java.util.Collections;
import java.util.Date;
import java.util.Arrays;
import java.util.List;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import org.bitcoinj.params.MainNetParams;
import org.bitcoinj.params.TestNet3Params;
import org.consenlabs.tokencore.wallet.address.BitcoinAddressCreator;
import org.consenlabs.tokencore.wallet.address.SegWitBitcoinAddressCreator;
import org.consenlabs.tokencore.wallet.transaction.EOSKey;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.keystore.EOSKeystore;
import org.consenlabs.tokencore.wallet.keystore.HDMnemonicKeystore;
import org.consenlabs.tokencore.wallet.keystore.V3MnemonicKeystore;
import org.consenlabs.tokencore.wallet.keystore.IMTKeystore;
import org.consenlabs.tokencore.wallet.WalletManager;
import org.consenlabs.tokencore.wallet.model.TokenException;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.validators.WIFValidator;

public class CoreConsumer {
    // The old public constructors must link without a consumer adding an EOS SDK.
    // Historical constructors are linked independently; the actual bounded synthetic
    // offline cases below are exercised, not a live network certification.
    static EOSTransaction transfer(SignParam p) {
        return new EOSTransaction(p, "contract", "from", "to", "0 EOS", "");
    }
    static EOSCreateAccount create(SignParam p) {
        return new EOSCreateAccount(p, "creator", "newname", "fixture", 0L);
    }
    static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
    static void packaged(Class<?> type, String artifact, String[] args) throws Exception {
        File expected = new File(args[1], "io/github/runlaideng/" + artifact + "/" + args[2]
                + "/" + artifact + "-" + args[2] + ".jar").getCanonicalFile();
        File actual = new File(type.getProtectionDomain().getCodeSource().getLocation().toURI());
        // Gradle may store artifacts in the dependency cache. Require byte identity and JAR execution.
        check(actual.isFile() && actual.getName().equals(expected.getName())
                && java.util.Arrays.equals(java.nio.file.Files.readAllBytes(actual.toPath()),
                    java.nio.file.Files.readAllBytes(expected.toPath())), "Wrong package: " + artifact);
    }
    static BigInteger n(JsonNode c, String field) {
        return new BigInteger(c.path(field).asText());
    }
    static void legacyCompatibility(String[] args) throws Exception {
        ObjectMapper mapper=new ObjectMapper();
        File root=new File(args[0],"src/test/resources");
        JsonNode addresses=mapper.readTree(new File(root,"bitcoin/legacy-key-address-vectors.json"));
        check(addresses.size()==6,"Missing independent legacy scalar/address vectors");
        for(JsonNode f:addresses){
            org.bitcoinj.core.NetworkParameters network="mainnet".equals(f.path("net").asText())
                    ?MainNetParams.get():TestNet3Params.get();
            byte[] key=NumericUtil.hexToBytes(f.path("key").asText());
            String wif=f.path("wif").asText(), uncompressed=f.path("uncompressedWif").asText();
            BitcoinAddressCreator p2pkh=new BitcoinAddressCreator(network);
            SegWitBitcoinAddressCreator nested=new SegWitBitcoinAddressCreator(network);
            check(p2pkh.fromPrivateKey(key).equals(f.path("address").asText()),"Legacy scalar P2PKH");
            check(p2pkh.fromPrivateKey(wif).equals(f.path("address").asText()),"Legacy WIF P2PKH");
            check(p2pkh.fromPrivateKey(uncompressed).equals(f.path("uncompressedAddress").asText()),"Legacy uncompressed WIF");
            check(nested.fromPrivateKey(wif).equals(f.path("nested").asText()),"Legacy nested WIF");
            check(new WIFValidator(wif,network,true).validate().equals(wif),"Legacy compressed WIF validation");
            check(EOSKey.privateToPublicKey(key).equals(f.path("eos").asText()),"Legacy EOS public key");
        }
        JsonNode structured=mapper.readTree(new File(root,"eos/structured-antelope-inputs.json"));
        JsonNode expected=mapper.readTree(new File(root,"eos/structured-antelope-wharfkit-4.0.2.json"));
        check(structured.size()==5,"Missing structured EOS fixtures");
        byte[] secret=NumericUtil.hexToBytes(structured.get(0).path("secret").asText());
        EOSKeystore.PermissionObject permission=new EOSKeystore.PermissionObject();
        permission.setPermission("active");
        permission.setPublicKey(EOSKey.privateToPublicKey(secret));
        Wallet wallet=new Wallet(EOSKeystore.create(new Metadata("EOS","TESTNET","fixture-only",""),
                "fixture-only","fixtureowner",Collections.singletonList(EOSKey.fromPrivate(secret).toBase58()),
                Collections.singletonList(permission)));
        for(JsonNode f:structured){
            SignParam p=new SignParam();
            p.setChainId(f.path("chainId").asText());
            p.setHeadBlockTime(new Date(f.path("headMillis").asLong()));
            p.setExp(f.path("expirySeconds").asLong());
            p.setLastIrreversibleBlockNum(f.path("lastBlock").asLong());
            p.setRefBlockPrefix(f.path("refPrefix").asLong());
            TxSignResult result;
            if("transfer".equals(f.path("type").asText())){
                result=new EOSTransaction(p,f.path("contract").asText(),f.path("creator").asText(),
                        f.path("receiver").asText(),f.path("quantity").asText(),f.path("memo").asText())
                        .signTransaction("fixture-only",wallet);
            }else{
                result=new EOSCreateAccount(p,f.path("creator").asText(),f.path("newAccount").asText(),
                        f.path("newKey").asText(),f.path("buyRam").asLong()).signTransaction(p.getChainId(),"fixture-only",wallet);
            }
            check(result.getTxHash().isEmpty() && mapper.readTree(result.getSignedTx()).equals(
                    expected.path(f.path("id").asText()).path("request")),"Legacy structured public DTO " + f.path("id").asText());
        }
    }

    static void mnemonicIntegrity(String[] args) throws Exception {
        ObjectMapper mapper=new ObjectMapper().setSerializationInclusion(JsonInclude.Include.NON_NULL);
        JsonNode fixture=mapper.readTree(new File(args[0],"src/test/resources/legacy-hd/independent-vectors.json"));
        String mnemonic=fixture.path("mnemonic").asText(), oldPass="public-fixture-A", otherPass="public-fixture-B", newPass="public-fixture-new";
        List<String> words=Arrays.asList(mnemonic.split(" "));
        JsonNode hd=fixture.path("hd").get(2);
        Metadata m=new Metadata("BITCOIN","TESTNET","public-fixture","");m.setSource(Metadata.FROM_MNEMONIC);m.setSegWit(Metadata.NONE);
        HDMnemonicKeystore first=HDMnemonicKeystore.create(m,oldPass,words,hd.path("path").asText());
        HDMnemonicKeystore second=HDMnemonicKeystore.create(m.clone(),otherPass,words,hd.path("path").asText());
        check(first.getXpub().equals(hd.path("xpub").asText()),"Packaged HD xpub");
        check(new Wallet(first).newReceiveAddress(7).equals(hd.path("addresses").path("7").asText()),"Packaged HD receive");
        byte[] expected=first.decryptCiphertext(oldPass);
        check(new String(expected,StandardCharsets.UTF_8).equals(hd.path("xprv").asText()),"Packaged HD xprv");

        JsonNode evm=fixture.path("v3").get(0);
        Metadata vmeta=new Metadata("ETHEREUM","MAINNET","public-fixture","");vmeta.setSource(Metadata.FROM_MNEMONIC);
        V3MnemonicKeystore inconsistent=V3MnemonicKeystore.create(vmeta,oldPass,words,evm.path("path").asText());
        String original=inconsistent.getAddress();
        inconsistent.setMnemonicPath(fixture.path("altered").path("evmPath").asText());
        boolean rejected=false;
        try{inconsistent.changePassword(oldPass,newPass);}catch(TokenException e){rejected=true;}
        check(rejected && original.equals(inconsistent.getAddress()) && inconsistent.verifyPassword(oldPass)
                && !inconsistent.verifyPassword(newPass),"Packaged inconsistent mnemonic rotation rejected");

        // Distinct synthetic records for the same address may occur in
        // historical backup sets; rotation must target the requested ID.
        Path dir=Files.createTempDirectory("tokencore-rc29-public-fixture");
        Path walletDir=Files.createDirectories(dir.resolve("wallets"));
        try {
            Path a=walletDir.resolve(first.getId()+".json"),b=walletDir.resolve(second.getId()+".json");
            mapper.writeValue(a.toFile(),first);mapper.writeValue(b.toFile(),second);
            WalletManager.storage=()->dir.toFile();
            WalletManager.scanWallets();
            check(WalletManager.getKeyMap().size()==2,"Packaged two historical IDs");
            String selected=WalletManager.findWalletByAddress("BITCOIN",first.getAddress()).getId();
            boolean chooseFirst=!selected.equals(first.getId());
            IMTKeystore target=chooseFirst?first:second, other=chooseFirst?second:first;
            String targetPw=chooseFirst?oldPass:otherPass, untouchedPw=chooseFirst?otherPass:oldPass;
            Path targetPath=chooseFirst?a:b, otherPath=chooseFirst?b:a;
            byte[] targetBefore=Files.readAllBytes(targetPath), otherBefore=Files.readAllBytes(otherPath);
            WalletManager.changePassword(target.getId(),targetPw,newPass);
            WalletManager.scanWallets();
            Wallet changed=WalletManager.mustFindWalletById(target.getId());
            Wallet untouched=WalletManager.mustFindWalletById(other.getId());
            check(changed.getKeystore().verifyPassword(newPass)&&!changed.getKeystore().verifyPassword(targetPw),"Packaged target password");
            check(untouched.getKeystore().verifyPassword(untouchedPw)&&!untouched.getKeystore().verifyPassword(newPass),"Packaged other password");
            check(!Arrays.equals(targetBefore,Files.readAllBytes(targetPath))
                    && Arrays.equals(otherBefore,Files.readAllBytes(otherPath)),"Packaged exact ID persistence");
            check(Arrays.equals(expected,changed.decryptMainKey(newPass)),"Packaged original primary retained");
        }finally{
            Arrays.fill(expected,(byte)0);
            WalletManager.clearKeystoreMap(); WalletManager.storage=null;
            // Only temporary, publicly known test fixture files are removed.
            try(java.util.stream.Stream<Path> paths=Files.walk(dir)){
                Path[] entries=paths.sorted(java.util.Comparator.reverseOrder()).toArray(Path[]::new);
                for(Path entry:entries)Files.deleteIfExists(entry);
            }
        }
    }

    public static void main(String[] args) throws Exception {
        packaged(CosmosCw20Transfer.class, "tokencore", args);
        EOSTransaction.class.getConstructor(SignParam.class, String.class, String.class,
                String.class, String.class, String.class);
        EOSCreateAccount.class.getConstructor(SignParam.class, String.class, String.class, String.class, Long.class);
        ImmutableList<ChildNumber> path = BIP44Util.generatePath("m/44'/145'/0'");
        check(path.size() == 3, "Guava public type linkage");
        byte[] scalar = new byte[32];
        scalar[31] = 2; // Deliberately public fixture; never fund.
        check(BitcoinCashAddress.fromPrivateKey(BitcoinCashAddress.Network.MAINNET, scalar).encode()
                .equals("bitcoincash:qqr2l4rteh7j9mu54sfz4gglysfyfgm7esufu9gq2x"), "BCH address vector");
        JsonNode vectors = new ObjectMapper().readTree(new File(args[0],
                "src/test/resources/cosmos-cw20/vector.json")).path("vectors");
        check(vectors.size() == 3, "Missing independent CosmJS fixtures");
        for (JsonNode v : vectors) {
            JsonNode c = v.path("case");
            String chain = c.path("chainId").asText();
            CosmosCw20Transfer payment = new CosmosCw20Transfer(c.path("prefix").asText(), chain,
                    v.path("sender").asText(), v.path("contract").asText(), v.path("recipient").asText(),
                    n(c, "amount"), c.path("feeDenom").asText(), n(c, "fee"),
                    n(c, "account"), n(c, "sequence"), n(c, "gas"), c.path("memo").asText(), n(c, "timeout"));
            TxSignResult result = payment.sign(chain, scalar);
            check(result.getTxHash().equals(v.path("txHash").asText())
                    && result.getSignedTx().equals(v.path("raw").asText()), "CW20 signed bytes");
        }
        legacyCompatibility(args);
        mnemonicIntegrity(args);
        System.out.println("Packaged core: public linkage, BCH address, 3 CosmJS vectors, legacy BTC/EOS addresses, 5 structured EOS fixtures and exact-ID mnemonic rotation");
    }
}
