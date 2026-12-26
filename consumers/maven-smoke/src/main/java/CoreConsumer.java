import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.google.common.collect.ImmutableList;
import io.eblock.eos4j.api.vo.SignParam;
import org.bitcoinj.crypto.ChildNumber;
import org.consenlabs.tokencore.wallet.address.BitcoinCashAddress;
import org.consenlabs.tokencore.wallet.address.StellarMuxedAddress;
import org.consenlabs.tokencore.wallet.address.Ss58AccountId32;
import org.consenlabs.tokencore.wallet.address.XdcAddress;
import org.consenlabs.tokencore.wallet.address.TonPublicAddress;
import org.consenlabs.tokencore.wallet.model.BIP44Util;
import org.consenlabs.tokencore.wallet.transaction.CosmosCw20Transfer;
import org.consenlabs.tokencore.wallet.transaction.EOSCreateAccount;
import org.consenlabs.tokencore.wallet.transaction.EOSTransaction;
import org.consenlabs.tokencore.wallet.transaction.StellarPayment;
import org.consenlabs.tokencore.wallet.transaction.StellarAccountCreation;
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
import org.consenlabs.tokencore.wallet.address.BitcoinWitnessAddress;
import org.consenlabs.tokencore.wallet.address.SegWitBitcoinAddressCreator;
import org.consenlabs.tokencore.wallet.transaction.EOSKey;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.keystore.EOSKeystore;
import org.consenlabs.tokencore.wallet.keystore.HDMnemonicKeystore;
import org.consenlabs.tokencore.wallet.keystore.V3MnemonicKeystore;
import org.consenlabs.tokencore.wallet.keystore.IMTKeystore;
import org.consenlabs.tokencore.wallet.keystore.V3Keystore;
import org.consenlabs.tokencore.wallet.keystore.LegacyEOSKeystore;
import org.consenlabs.tokencore.wallet.model.Messages;
import com.fasterxml.jackson.databind.node.ObjectNode;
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

    static void rawRotationIntegrity(String[] args) throws Exception {
        final ObjectMapper mapper=new ObjectMapper().setSerializationInclusion(JsonInclude.Include.NON_NULL);
        JsonNode fixture=mapper.readTree(new File(args[0],"src/test/resources/wallet-rotation/public-vectors.json")).path("vectors");
        Path dir=Files.createTempDirectory("tokencore-raw-rotation-public-fixtures");
        Path wallets=Files.createDirectories(dir.resolve("wallets"));
        final String oldPass="public-r30-old",newPass="public-r30-new";
        try {
            WalletManager.storage=()->dir.toFile();
            List<String> labels=Arrays.asList("eth-legacy-spelling","tron-hex","filecoin-testnet-canonical","bch-compressed","solana");
            for(JsonNode row:fixture) {
                if(!labels.contains(row.path("label").asText())) continue;
                String chain=row.path("chain").asText(),stored=row.path("stored").asText(),key=row.path("key").asText();
                Metadata meta=new Metadata(chain,row.path("network").asText(),"offline public fixture","",Metadata.NONE);
                meta.setSource(row.path("wif").asBoolean()?Metadata.FROM_WIF:Metadata.FROM_PRIVATE);
                V3Keystore a=V3Keystore.create(meta,oldPass,key),b=V3Keystore.create(meta.clone(),oldPass+"-other",key);
                check(a.getAddress().equals(row.path("address").asText()),"Independent raw wallet address");
                a.setAddress(stored); b.setAddress(stored);
                if(chain.equals("ETHEREUM")) a.setVersion(1);
                Path first=wallets.resolve(a.getId()+".json"),second=wallets.resolve(b.getId()+".json");
                mapper.writeValue(first.toFile(),a);mapper.writeValue(second.toFile(),b);
                byte[] original=Files.readAllBytes(first),untouched=Files.readAllBytes(second);
                byte[] expected=row.path("wif").asBoolean()?key.getBytes(StandardCharsets.UTF_8):NumericUtil.hexToBytes(key);
                WalletManager.scanWallets();
                boolean rejected=false;
                try{WalletManager.changePassword(a.getId(),"incorrect",newPass);}catch(TokenException e){rejected=true;}
                check(rejected&&Arrays.equals(original,Files.readAllBytes(first)),"Packaged incorrect password preserves original");
                WalletManager.changePassword(a.getId(),oldPass,newPass);WalletManager.scanWallets();
                Wallet changed=WalletManager.mustFindWalletById(a.getId());
                check(stored.equals(changed.getAddress())&&a.getId().equals(changed.getId())
                        && Arrays.equals(expected,changed.decryptMainKey(newPass))
                        && changed.getKeystore().getVersion()==a.getVersion(),"Packaged raw original key, address and version");
                check(changed.getKeystore().verifyPassword(newPass)&&!changed.getKeystore().verifyPassword(oldPass)
                        && Arrays.equals(untouched,Files.readAllBytes(second))
                        && WalletManager.mustFindWalletById(b.getId()).getKeystore().verifyPassword(oldPass+"-other"),
                        "Packaged exact raw backup target and other backup intact");
                ObjectNode inconsistent=(ObjectNode)mapper.readTree(Files.readAllBytes(first));
                inconsistent.put("address","other-public-fixture-account");
                mapper.writeValue(first.toFile(),inconsistent);WalletManager.scanWallets();
                byte[] bad=Files.readAllBytes(first);rejected=false;
                try{WalletManager.changePassword(a.getId(),newPass,oldPass);}catch(TokenException e){rejected=true;}
                check(rejected&&Arrays.equals(bad,Files.readAllBytes(first)),"Packaged contradictory identity never rewritten");
            }
            EOSKeystore eos=new EOSKeystore();
            LegacyEOSKeystore legacy=new LegacyEOSKeystore();
            for(IMTKeystore store:Arrays.asList(eos,legacy)){
                boolean unsupported=false;
                try {store.changePassword(oldPass,newPass);} catch(TokenException e) {
                    unsupported=Messages.WALLET_PASSWORD_ROTATION_UNSUPPORTED.equals(e.getMessage());
                }
                check(unsupported,"Packaged unsupported EOS password rotation has explicit exception");
            }
        } finally {
            WalletManager.clearKeystoreMap();WalletManager.storage=null;
            try(java.util.stream.Stream<Path> paths=Files.walk(dir)){
                for(Path entry:paths.sorted(java.util.Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(entry);
            }
        }
    }

    static void stellarMuxedRecipients(String[] args) throws Exception {
        packaged(StellarMuxedAddress.class, "tokencore", args);
        JsonNode vectors = new ObjectMapper().readTree(new File(args[0],
                "src/test/resources/stellar-muxed-payment-reference.json"));
        check(vectors.size() == 5, "Missing independent Stellar muxed fixtures");
        byte[] seed = new byte[32];
        Arrays.fill(seed, (byte) 25); // Public fixture, never fund.
        for (JsonNode v : vectors) {
            String sender = v.path("sender").asText(), recipient = v.path("recipient").asText();
            StellarMuxedAddress destination = StellarMuxedAddress.parse(recipient);
            check(destination.getBaseAccount().equals(v.path("base").asText())
                    && destination.getId().equals(n(v, "id")), "Stellar exact muxed recipient");
            StellarPayment.Network network = StellarPayment.Network.valueOf(v.path("network").asText());
            long units = n(v, "units").longValueExact(), sequence = n(v, "sequence").longValueExact();
            long fee = n(v, "fee").longValueExact(), expires = n(v, "expires").longValueExact();
            StellarPayment payment = v.path("code").isNull()
                    ? StellarPayment.nativeToMuxed(network, sender, recipient, units, sequence, fee, expires)
                    : StellarPayment.issuedAssetToMuxed(network, sender, recipient, v.path("code").asText(),
                            v.path("issuer").asText(), units, sequence, fee, expires);
            StellarPayment.Signed signed = payment.sign(network, seed);
            check(signed.getEnvelopeXdrBase64().equals(v.path("xdr").asText())
                    && signed.getTransactionHashHex().equals(v.path("hash").asText()), "Stellar muxed signed bytes");
        }
    }

    static void stellarAccountCreation(String[] args) throws Exception {
        packaged(StellarAccountCreation.class, "tokencore", args);
        JsonNode vectors = new ObjectMapper().readTree(new File(args[0],
                "src/test/resources/stellar-create-account-reference.json"));
        check(vectors.size() == 3, "Missing independent Stellar CreateAccount fixtures");
        byte[] seed = new byte[32];
        Arrays.fill(seed, (byte) 41); // Public fixture; never fund.
        for (JsonNode v : vectors) {
            StellarPayment.Network network = StellarPayment.Network.valueOf(v.path("network").asText());
            StellarPayment.Signed signed = new StellarAccountCreation(network, v.path("sender").asText(),
                    v.path("recipient").asText(), n(v, "units").longValueExact(), n(v, "reserve").longValueExact(),
                    n(v, "sequence").longValueExact(), n(v, "fee").longValueExact(), n(v, "expires").longValueExact())
                    .sign(network, seed);
            check(signed.getEnvelopeXdrBase64().equals(v.path("xdr").asText())
                    && signed.getTransactionHashHex().equals(v.path("hash").asText()), "Stellar CreateAccount signed bytes");
        }
    }

    static void bitcoinWitnessAddresses(String[] args) throws Exception {
        packaged(BitcoinWitnessAddress.class, "tokencore", args);
        String main = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
        byte[] program = NumericUtil.hexToBytes("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
        BitcoinWitnessAddress decoded = BitcoinWitnessAddress.decode(BitcoinWitnessAddress.Prefix.MAINNET, main);
        check(decoded.getVersion() == 1 && Arrays.equals(decoded.getProgram(), program),
                "Packaged BIP350 Taproot program");
        check(BitcoinWitnessAddress.fromProgram(BitcoinWitnessAddress.Prefix.MAINNET, 1, program)
                .encode().equals(main), "Packaged BIP350 lowercase encoding");
    }

    static void ss58AccountFormats(String[] args) throws Exception {
        packaged(Ss58AccountId32.class, "tokencore", args);
        String kusama = "HNZata7iMYWmk5RvZRTiAsSDhV8366zq2YGb3tLH5Upf74F";
        String substrate = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
        byte[] account = Ss58AccountId32.decode(2, kusama);
        check(Arrays.equals(account, NumericUtil.hexToBytes(
                "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d")), "Packaged SS58 AccountId32 bytes");
        check(Ss58AccountId32.encode(42, account).equals(substrate), "Packaged SS58 prefix conversion");
    }

    static void tonPublicAddressFormats(String[] args) throws Exception {
        packaged(TonPublicAddress.class, "tokencore", args);
        String master = "-1:538fa7cc24ff8eaa101d84a5f1ab7e832fe1d84b309cdfef4ee94373aac80f7d";
        String published = "Ef9Tj6fMJP-OqhAdhKXxq36DL-HYSzCc3-9O6UNzqsgPfYFX";
        TonPublicAddress.Friendly parsed = TonPublicAddress.decodeFriendly(published);
        check(parsed.workchain() == -1 && parsed.toRaw().equals(master)
                        && parsed.isBounceable() && !parsed.isTestOnly()
                        && TonPublicAddress.encodeFriendly(master, true, false, true).equals(published),
                "Packaged TON masterchain public address");
        String test = "0f9Tj6fMJP-OqhAdhKXxq36DL-HYSzCc3-9O6UNzqsgPfWcY";
        TonPublicAddress.Friendly testAddress = TonPublicAddress.decodeFriendly(test.replace('-', '+'));
        check(testAddress.isTestOnly() && !testAddress.isBounceable()
                        && testAddress.toRaw().equals(master) && testAddress.toFriendly(true).equals(test),
                "Packaged TON public format flags");
    }

    static void xdcAddressFormats(String[] args) throws Exception {
        packaged(XdcAddress.class, "tokencore", args);
        String xdc = "xdc71C7656EC7ab88b098defB751B7401B5f6d8976F";
        String evm = "0x71C7656EC7ab88b098defB751B7401B5f6d8976F";
        byte[] expected = NumericUtil.hexToBytes("71c7656ec7ab88b098defb751b7401b5f6d8976f");
        check(XdcAddress.toEvm(xdc).equals(evm) && XdcAddress.toXdc(evm).equals(xdc),
                "Packaged XDC case-preserving prefix conversion");
        check(Arrays.equals(XdcAddress.decode(xdc), expected) && Arrays.equals(XdcAddress.decode(evm), expected),
                "Packaged XDC address bytes");
        check(XdcAddress.encodeXdc(expected).equals("xdc71c7656ec7ab88b098defb751b7401b5f6d8976f"),
                "Packaged XDC lowercase encoding");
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
        rawRotationIntegrity(args);
        stellarMuxedRecipients(args);
        stellarAccountCreation(args);
        bitcoinWitnessAddresses(args);
        ss58AccountFormats(args);
        xdcAddressFormats(args);
        tonPublicAddressFormats(args);
        System.out.println("Packaged core: public linkage, BCH, BIP350, SS58 AccountId32, XDC and TON public addresses, 3 CosmJS and 5 Stellar muxed and 3 CreateAccount vectors, legacy BTC/EOS addresses, 5 structured EOS fixtures and exact-ID raw/mnemonic rotation with historical formats");
    }
}
