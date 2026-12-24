package org.consenlabs.tokencore.wallet;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.keystore.*;
import org.consenlabs.tokencore.wallet.chain.*;
import org.consenlabs.tokencore.wallet.network.CustomBitcoinStyleNetParams;
import org.consenlabs.tokencore.wallet.model.*;
import org.consenlabs.tokencore.wallet.transaction.EOSKey;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;
import static org.consenlabs.tokencore.wallet.RawHistoricalRotationDriver.*;

class UnifiedRotationContractTest {
    @TempDir Path dir;
    private KeystoreStorage previous;
    static final String WORDS="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    @BeforeEach void before() { previous=WalletManager.storage; }
    @AfterEach void after() { WalletManager.clearKeystoreMap(); WalletManager.storage=previous; }
    static JsonNode fixture() throws Exception {
        try(InputStream in=UnifiedRotationContractTest.class.getResourceAsStream("/wallet-rotation/public-vectors.json")) {
            assertNotNull(in); return JSON.readTree(in);
        }
    }
    static JsonNode vector(JsonNode vectors,String label) {
        for(JsonNode v:vectors.path("vectors")) if(label.equals(field(v,"label"))) return v;
        throw new AssertionError(label);
    }
    static Path file(IMTKeystore s) { return WalletManager.generateWalletFile(s.getId()).toPath(); }
    static void persist(IMTKeystore s) { WalletManager.createWallet(s); WalletManager.scanWallets(); }
    static void rejects(IMTKeystore s, String expected, String old) throws Exception {
        byte[] prior=Files.readAllBytes(file(s));
        TokenException failure=assertThrows(TokenException.class,()->WalletManager.changePassword(s.getId(),old,NEW));
        if(expected!=null) assertEquals(expected, failure.getMessage());
        assertArrayEquals(prior,Files.readAllBytes(file(s)));
        WalletManager.scanWallets();
        assertTrue(WalletManager.mustFindWalletById(s.getId()).getKeystore().verifyPassword(old));
        assertFalse(WalletManager.mustFindWalletById(s.getId()).getKeystore().verifyPassword(NEW));
    }

    @Test void everyRawHistoricalFamilyAndVersionRetainsExactIdentityAndMetadata() throws Exception {
        JsonNode vectors=fixture();
        create(vectors,dir.resolve("roundtrip"));
        verify(vectors,dir.resolve("roundtrip"));
        assertEquals(28,vectors.path("vectors").size());
    }

    @Test void directRawApiAlsoPreservesIndependentAddressAndOriginalBytes() throws Exception {
        for(JsonNode row:fixture().path("vectors")) {
            V3Keystore original=make(row,OLD);
            V3Keystore rebuilt=(V3Keystore)original.changePassword(OLD,NEW);
            assertEquals(original.getId(),rebuilt.getId());
            assertEquals(original.getVersion(),rebuilt.getVersion());
            assertEquals(original.getAddress(),rebuilt.getAddress());
            assertArrayEquals(expectedKey(row),rebuilt.decryptCiphertext(NEW));
            assertEquals(JSON.valueToTree(original.getMetadata()),JSON.valueToTree(rebuilt.getMetadata()));
            assertTrue(rebuilt.verifyPassword(NEW));assertFalse(rebuilt.verifyPassword(OLD));
            assertTrue(original.verifyPassword(OLD));
        }
    }

    @Test void duplicateSameAddressRecordsRotateOnlyTheRequestedOriginalId() throws Exception {
        storage(dir); JsonNode vector=vector(fixture(),"eth");
        V3Keystore a=make(vector,OLD+"-a"),b=make(vector,OLD+"-b");
        WalletManager.createWallet(a);WalletManager.createWallet(b);WalletManager.scanWallets();
        String selected=WalletManager.findWalletByAddress("ETHEREUM",a.getAddress()).getId();
        V3Keystore target=selected.equals(a.getId())?b:a, other=target==a?b:a;
        String targetPassword=target==a?OLD+"-a":OLD+"-b";
        String otherPassword=other==a?OLD+"-a":OLD+"-b";
        byte[] original=Files.readAllBytes(file(target)),untouched=Files.readAllBytes(file(other));
        WalletManager.changePassword(target.getId(),targetPassword,NEW);WalletManager.scanWallets();
        assertEquals(2,WalletManager.getKeyMap().size());
        assertFalse(Arrays.equals(original,Files.readAllBytes(file(target))));
        assertArrayEquals(untouched,Files.readAllBytes(file(other)));
        assertTrue(WalletManager.mustFindWalletById(target.getId()).getKeystore().verifyPassword(NEW));
        assertFalse(WalletManager.mustFindWalletById(target.getId()).getKeystore().verifyPassword(targetPassword));
        assertTrue(WalletManager.mustFindWalletById(other.getId()).getKeystore().verifyPassword(otherPassword));
        assertFalse(WalletManager.mustFindWalletById(other.getId()).getKeystore().verifyPassword(NEW));
    }

    @Test void wrongFilenameAndMissingTargetDoNotRenameOrReplaceOtherBackup() throws Exception {
        storage(dir); JsonNode vector=vector(fixture(),"eth");
        V3Keystore a=make(vector,OLD+"-a"),b=make(vector,OLD+"-b");
        WalletManager.createWallet(a);WalletManager.createWallet(b);
        Path one=file(a),two=file(b),temp=dir.resolve("swap");
        Files.move(one,temp);Files.move(two,one);Files.move(temp,two);
        byte[] original=Files.readAllBytes(one),other=Files.readAllBytes(two);
        WalletManager.scanWallets();
        assertThrows(TokenException.class,()->WalletManager.changePassword(a.getId(),OLD+"-a",NEW));
        assertArrayEquals(original,Files.readAllBytes(one));assertArrayEquals(other,Files.readAllBytes(two));
        Files.move(one,temp);
        assertThrows(TokenException.class,()->WalletManager.changePassword(a.getId(),OLD+"-a",NEW));
        assertFalse(Files.exists(one));assertArrayEquals(other,Files.readAllBytes(two));
    }

    @Test void staleLoadedRecordDoesNotOverwriteANewerSameIdSameAddressBackup() throws Exception {
        storage(dir);JsonNode vector=vector(fixture(),"eth");
        V3Keystore old=make(vector,OLD), newer=make(vector,"another-synthetic-password");
        persist(old); newer.setId(old.getId());
        WalletManager.writeToFile(newer,file(old).toFile());
        byte[] intact=Files.readAllBytes(file(old));
        assertThrows(TokenException.class,()->WalletManager.changePassword(old.getId(),OLD,NEW));
        assertArrayEquals(intact,Files.readAllBytes(file(old)));
        WalletManager.scanWallets();
        assertTrue(WalletManager.mustFindWalletById(old.getId()).getKeystore().verifyPassword("another-synthetic-password"));
    }

    @Test void contradictoryRawAddressesAndMetadataFailDirectAndPersistedPaths() throws Exception {
        JsonNode vectors=fixture();
        String[][] wrong={{"eth","0000000000000000000000000000000000000001"},
                {"eth","0x7e5F4552091A69125d5DfCb7b8C2659029395Bdf"},
                {"tron","42"+field(vector(vectors,"eth"),"key").substring(24)},
                {"filecoin","t"+field(vector(vectors,"filecoin"),"stored").substring(1)},
                {"btc-main-compressed",field(vector(vectors,"btc-test-compressed"),"stored")},
                {"solana","11111111111111111111111111111111"}};
        for(int i=0;i<wrong.length;i++){
            storage(dir.resolve("bad-"+i));V3Keystore s=make(vector(vectors,wrong[i][0]),OLD);
            s.setAddress(wrong[i][1]);persist(s);
            assertThrows(TokenException.class,()->s.changePassword(OLD,NEW));rejects(s,null,OLD);
        }
        storage(dir.resolve("wrong-wif-format"));V3Keystore s=make(vector(vectors,"btc-main-compressed"),OLD);
        s.getMetadata().setSource(Metadata.FROM_PRIVATE);persist(s);
        assertThrows(TokenException.class,()->s.changePassword(OLD,NEW));rejects(s,null,OLD);
        storage(dir.resolve("wrong-wif-network"));V3Keystore w=make(vector(vectors,"btc-main-compressed"),OLD);
        w.getMetadata().setNetwork(Network.TESTNET);persist(w);rejects(w,null,OLD);
    }

    @Test void historicalKnownPropertyCasePreservedAndUnknownCredentialExtensionsRejected() throws Exception {
        storage(dir);V3Keystore s=make(vector(fixture(),"eth-v1"),OLD);persist(s);
        ObjectNode historical=(ObjectNode)JSON.readTree(Files.readAllBytes(file(s)));
        historical.set("Crypto",historical.remove("crypto"));historical.set("Address",historical.remove("address"));
        ObjectNode metadata=(ObjectNode)historical.path("imTokenMeta");
        metadata.set("Name",metadata.remove("name"));
        JSON.writeValue(file(s).toFile(),historical);WalletManager.scanWallets();
        WalletManager.changePassword(s.getId(),OLD,NEW);WalletManager.scanWallets();
        ObjectNode newData=(ObjectNode)JSON.readTree(Files.readAllBytes(file(s)));
        assertTrue(newData.has("Crypto"));assertFalse(newData.has("crypto"));
        newData.remove("Crypto");historical.remove("Crypto");assertEquals(historical,newData);
        assertTrue(WalletManager.mustFindWalletById(s.getId()).getKeystore().verifyPassword(NEW));
        for(String extra:new String[]{"encMnemonic","keyPathPrivates","unrecognizedExtension","ADDRESS"}){
            storage(dir.resolve("extra-"+extra));V3Keystore ex=make(vector(fixture(),"eth-v1"),OLD);persist(ex);
            ObjectNode data=(ObjectNode)JSON.readTree(Files.readAllBytes(file(ex)));
            data.put(extra,"synthetic-unrecognized-record");JSON.writeValue(file(ex).toFile(),data);WalletManager.scanWallets();
            byte[] prior=Files.readAllBytes(file(ex));
            assertThrows(TokenException.class,()->WalletManager.changePassword(ex.getId(),OLD,NEW));
            assertArrayEquals(prior,Files.readAllBytes(file(ex)));
        }
    }

    static Metadata mnemonicMeta(String chain, String network) {
        Metadata m=new Metadata(chain,network,"public fixture","",Metadata.NONE);
        m.setSource(Metadata.FROM_MNEMONIC);
        m.setTimestamp(1546300800L);
        return m;
    }
    static List<String> words(){return Arrays.asList(WORDS.split(" "));}
    @Test void mnemonicAndHdRetainExactAuxiliaryPlaintextAndMetadataAsWellAsPrimary() throws Exception {
        String exactMnemonic="  "+WORDS.replace(" ","  ")+"  ";
        byte[] originalWords=exactMnemonic.getBytes(StandardCharsets.UTF_8);
        for(boolean hd:new boolean[]{false,true}){
            storage(dir.resolve(hd?"hd":"v3-mnemonic"));
            IMTKeystore ks=hd?HDMnemonicKeystore.create(mnemonicMeta("BITCOIN","MAINNET"),OLD,words(),"m/44'/0'/0'")
                    :V3MnemonicKeystore.create(mnemonicMeta("ETHEREUM","MAINNET"),OLD,words(),"m/44'/60'/0'/0/0");
            ((EncMnemonicKeystore)ks).setEncMnemonic(ks.getCrypto().deriveEncPair(OLD,originalWords));
            ks.getMetadata().setTimestamp(1546300800L);
            if(!hd)ks.setAddress("0X"+ks.getAddress().toUpperCase(Locale.ROOT));
            persist(ks);
            byte[] primary=ks.decryptCiphertext(OLD);
            ObjectNode old=(ObjectNode)JSON.readTree(Files.readAllBytes(file(ks)));
            WalletManager.changePassword(ks.getId(),OLD,NEW);WalletManager.scanWallets();
            IMTKeystore after=WalletManager.getKeyMap().get(ks.getId());
            assertEquals(ks.getId(),after.getId()); assertEquals(ks.getAddress(),after.getAddress());
            assertArrayEquals(primary,after.decryptCiphertext(NEW));
            assertArrayEquals(originalWords,after.getCrypto().decryptEncPair(NEW,((EncMnemonicKeystore)after).getEncMnemonic()));
            assertThrows(TokenException.class,()->after.getCrypto().decryptEncPair(OLD,((EncMnemonicKeystore)after).getEncMnemonic()));
            ObjectNode replacement=(ObjectNode)JSON.readTree(Files.readAllBytes(file(ks)));
            assertNotEquals(old.path("crypto"),replacement.path("crypto"));assertNotEquals(old.path("encMnemonic"),replacement.path("encMnemonic"));
            old.remove(Arrays.asList("crypto","encMnemonic"));replacement.remove(Arrays.asList("crypto","encMnemonic"));
            assertEquals(old,replacement);
        }
    }

    @Test void everyPreviouslyConstructibleMnemonicFamilyRetainsItsLegacyPrimaryAndAddress() throws Exception {
        ChainRegistry registry=ChainRegistry.getInstance();
        registry.registerEvm(new EvmChainRegistration("ROTATION_FIXTURE_EVM",777001L,"m/44'/60'/0'/0/0"));
        registry.registerUtxo(new UtxoChainRegistration("ROTATION_FIXTURE_UTXO",
                new CustomBitcoinStyleNetParams("synthetic.rotation.utxo",48,22,158,0x0488b21e,0x0488ade4,true),"m/44'/3'/0'"));
        String[] families={"ETHEREUM","TRON","FILECOIN","BITCOIN","LITECOIN","DASH","DOGECOIN","BITCOINCASH","BITCOINSV",
                "COSMOS","APTOS","STELLAR","POLKADOT_ASSET_HUB","NEAR","SUI","XRP","SOLANA","ROTATION_FIXTURE_EVM","ROTATION_FIXTURE_UTXO"};
        // These are existing direct legacy V3Mnemonic constructors, not a claim
        // that their old BIP32 secp derivation is each protocol's native wallet format.
        byte[] expected=NumericUtil.hexToBytes("1ab42cc412b618bdea3a599e3c9bae199ebf030895b039e9db1e30dafb12b727");
        for(String family:families){
            storage(dir.resolve(family));V3MnemonicKeystore ks=V3MnemonicKeystore.create(
                    mnemonicMeta(family,"MAINNET"),OLD,words(),"m/44'/60'/0'/0/0");
            persist(ks);
            assertArrayEquals(expected,ks.decryptCiphertext(OLD));
            WalletManager.changePassword(ks.getId(),OLD,NEW);WalletManager.scanWallets();
            IMTKeystore after=WalletManager.getKeyMap().get(ks.getId());
            assertArrayEquals(expected,after.decryptCiphertext(NEW),family);
            assertEquals(ks.getAddress(),after.getAddress(),family);
            assertFalse(after.verifyPassword(OLD),family);
            assertEquals(WORDS,WalletManager.exportMnemonic(ks.getId(),NEW).getMnemonic(),family);
        }
        for(String chain:new String[]{"BITCOIN","LITECOIN","DASH","DOGECOIN","BITCOINCASH","BITCOINSV"}) {
            storage(dir.resolve("hd-"+chain));HDMnemonicKeystore ks=HDMnemonicKeystore.create(mnemonicMeta(chain,"MAINNET"),OLD,words(),"m/44'/0'/0'");
            persist(ks);byte[] primary=ks.decryptCiphertext(OLD);
            WalletManager.changePassword(ks.getId(),OLD,NEW);WalletManager.scanWallets();
            HDMnemonicKeystore after=(HDMnemonicKeystore)WalletManager.getKeyMap().get(ks.getId());
            assertArrayEquals(primary,after.decryptCiphertext(NEW),chain);
            assertEquals(ks.getAddress(),after.getAddress(),chain);assertEquals(ks.getXpub(),after.getXpub(),chain);
            assertFalse(after.verifyPassword(OLD),chain);assertEquals(WORDS,WalletManager.exportMnemonic(ks.getId(),NEW).getMnemonic(),chain);
        }
    }

    @Test void inconsistentTypeAndMainnetOnlyUtxoMetadataAreRejectedWithoutMigration() throws Exception {
        storage(dir.resolve("type")); V3Keystore a=make(vector(fixture(),"eth"),OLD);
        a.getMetadata().setWalletType(Metadata.HD);persist(a);rejects(a,null,OLD);
        storage(dir.resolve("testnet"));V3Keystore b=make(vector(fixture(),"ltc-compressed"),OLD);
        b.getMetadata().setNetwork(Network.TESTNET);persist(b);rejects(b,null,OLD);
        storage(dir.resolve("curve"));HDMnemonicKeystore c=HDMnemonicKeystore.create(mnemonicMeta("BITCOIN","MAINNET"),OLD,words(),"m/44'/0'/0'");
        c.getInfo().setCurve("ed25519");persist(c);rejects(c,null,OLD);
    }

    @Test void currentAndLegacyEosReturnClearUnsupportedErrorAndPreserveAllFiles() throws Exception {
        byte[] scalar=NumericUtil.hexToBytes("0000000000000000000000000000000000000000000000000000000000000001");
        String wif=EOSKey.fromPrivate(scalar).toBase58();
        EOSKeystore.PermissionObject permission=new EOSKeystore.PermissionObject();
        permission.setPermission("active");permission.setPublicKey(EOSKey.privateToPublicKey(scalar));
        IMTKeystore[] wallets={EOSKeystore.create(mnemonicMeta("EOS","MAINNET"),OLD,"fixtureowner",Collections.singletonList(wif),Collections.singletonList(permission)),
                EOSKeystore.create(mnemonicMeta("EOS","MAINNET"),OLD,"fixtureowner",words(),"m/44'/194'/0'/0/0",Collections.emptyList()),
                LegacyEOSKeystore.create(mnemonicMeta("EOS","MAINNET"),"fixtureowner",OLD,wif)};
        for(int i=0;i<wallets.length;i++){
            storage(dir.resolve("eos-"+i));IMTKeystore eos=wallets[i];persist(eos);
            assertEquals(Messages.WALLET_PASSWORD_ROTATION_UNSUPPORTED,
                    assertThrows(TokenException.class,()->eos.changePassword(OLD,NEW)).getMessage());
            rejects(eos,Messages.WALLET_PASSWORD_ROTATION_UNSUPPORTED,OLD);
        }
    }

    @Test void externallyDelegatedPasswordMethodIsNotReplacedOrAskedForPrivateKey() throws Exception {
        storage(dir);
        ExternalRotation mock=new ExternalRotation();
        WalletManager.createWallet(mock);
        WalletManager.changePassword(mock.getId(),OLD,NEW);
        IMTKeystore after=WalletManager.getKeyMap().get(mock.getId());
        assertEquals(1,((ExternalRotation)after).getRotationCount());
        assertEquals(mock.getAddress(),after.getAddress());
        assertEquals(1,JSON.readTree(Files.readAllBytes(file(mock))).path("rotationCount").asInt());
    }
    public static final class ExternalRotation extends IMTKeystore {
        private int rotationCount;
        public ExternalRotation(){setAddress("opaque-public-account");setVersion(20000);}
        public int getRotationCount(){return rotationCount;}
        @Override public byte[] decryptCiphertext(String passwd){throw new AssertionError("No key access for delegate");}
        @Override public Keystore changePassword(String oldPassword,String newPassword){
            ExternalRotation updated=new ExternalRotation();
            updated.setId(getId());updated.setAddress(getAddress());updated.rotationCount=rotationCount+1;
            return updated;
        }
    }
}
