package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.eblock.eos4j.api.vo.SignParam;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.keystore.EOSKeystore;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.*;

class LegacyEosStructuredCompatibilityTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static JsonNode fixture(String filename) throws Exception {
        try (InputStream in = LegacyEosStructuredCompatibilityTest.class.getResourceAsStream("/eos/" + filename)) {
            assertNotNull(in);
            return JSON.readTree(in);
        }
    }
    private static JsonNode inputs() throws Exception { return fixture("structured-antelope-inputs.json"); }
    private static JsonNode expected() throws Exception { return fixture("structured-antelope-wharfkit-4.0.2.json"); }

    private static LegacyEosStructuredSigner.Prepared prepared(JsonNode f) {
        SignParam params = LegacyEosStructuredInteropDriver.parameters(f);
        if ("transfer".equals(f.path("type").asText())) {
            return LegacyEosStructuredSigner.transfer(params, f.path("contract").asText(),
                    f.path("creator").asText(), f.path("receiver").asText(),
                    f.path("quantity").asText(), f.path("memo").asText());
        }
        return LegacyEosStructuredSigner.create(params, f.path("creator").asText(),
                f.path("newAccount").asText(), f.path("newKey").asText(), f.path("buyRam").asLong());
    }

    @Test void publicStructuredEntrypointsMatchIndependentAbiDigestAndCanonicalK1Signature() throws Exception {
        JsonNode expected = expected();
        int count = 0;
        for (JsonNode f : inputs()) {
            String id = f.path("id").asText();
            byte[] key = NumericUtil.hexToBytes(f.path("secret").asText());
            LegacyEosStructuredInteropDriver.FixtureWallet wallet =
                    new LegacyEosStructuredInteropDriver.FixtureWallet(key);
            byte[] signingData = prepared(f).signingData();
            assertEquals(expected.path(id).path("signingData").asText(), NumericUtil.bytesToHex(signingData), id);
            assertEquals(expected.path(id).path("digest").asText(), NumericUtil.bytesToHex(Hash.sha256(signingData)), id);
            TxSignResult result = LegacyEosStructuredInteropDriver.wrapper(f, wallet);
            JsonNode actual = JSON.readTree(result.getSignedTx());
            assertEquals(expected.path(id).path("request"), actual, id);
            assertEquals("", result.getTxHash());
            assertEquals(1, wallet.reads);
            assertArrayEquals(new byte[32], wallet.decrypted);
            assertArrayEquals(key, wallet.key);
            assertNotEquals(expected.path(id).path("oldSignature"), actual.path("signatures").get(0));
            count++;
        }
        assertEquals(5, count);
    }

    @Test void actualEncryptedEosKeystoreUsesSamePublicStructuredEntryPoints() throws Exception {
        JsonNode cases = inputs();
        byte[] key = NumericUtil.hexToBytes(cases.get(0).path("secret").asText());
        EOSKeystore.PermissionObject permission = new EOSKeystore.PermissionObject();
        permission.setPermission("active");
        permission.setPublicKey(EOSKey.privateToPublicKey(key));
        EOSKeystore store = EOSKeystore.create(new Metadata("EOS","TESTNET","fixture-only",""),
                "fixture-only", "fixtureowner", Collections.singletonList(EOSKey.fromPrivate(key).toBase58()), Collections.singletonList(permission));
        Wallet wallet = new Wallet(store);
        JsonNode expected = expected();
        for (JsonNode f : new JsonNode[]{cases.get(0), cases.get(3)}) {
            TxSignResult out = LegacyEosStructuredInteropDriver.wrapper(f,wallet);
            assertEquals(expected.path(f.path("id").asText()).path("request"), JSON.readTree(out.getSignedTx()));
        }
    }

    @Test void validatedLegacyDtoUsesSignParamChainAndLow16Tapos() throws Exception {
        // The explicit chainId parameter on the old create-account method has
        // historically been ignored. Preserve the effective SignParam contract.
        JsonNode f=inputs().get(4);
        SignParam params=LegacyEosStructuredInteropDriver.parameters(f);
        LegacyEosStructuredInteropDriver.FixtureWallet wallet =
                new LegacyEosStructuredInteropDriver.FixtureWallet(NumericUtil.hexToBytes(f.path("secret").asText()));
        TxSignResult out=new EOSCreateAccount(params,f.path("creator").asText(),f.path("newAccount").asText(),
                f.path("newKey").asText(),f.path("buyRam").asLong()).signTransaction("unused-legacy-argument","fixture-only",wallet);
        JsonNode actual=JSON.readTree(out.getSignedTx());
        assertEquals(expected().path(f.path("id").asText()).path("request"),actual);
        assertEquals(65535,actual.path("transaction").path("ref_block_num").asInt());
        assertEquals(0xffffffffL,params.getLastIrreversibleBlockNum().longValue());
    }

    private static void reject(JsonNode f,String field,Object value) {
        ObjectNode input=f.deepCopy();
        input.set(field,JSON.valueToTree(value));
        LegacyEosStructuredInteropDriver.FixtureWallet wallet =
                new LegacyEosStructuredInteropDriver.FixtureWallet(NumericUtil.hexToBytes(f.path("secret").asText()));
        assertThrows(IllegalArgumentException.class,()->LegacyEosStructuredInteropDriver.wrapper(input,wallet),field);
        assertEquals(0,wallet.reads,field);
        assertNull(wallet.decrypted);
    }

    @Test void rejectsMislabelledSyntheticWalletKeyWithoutReturningASignature() throws Exception {
        JsonNode f = inputs().get(0);
        byte[] key = NumericUtil.hexToBytes(f.path("secret").asText());
        String otherLabel = inputs().get(3).path("newKey").asText();
        LegacyEosStructuredInteropDriver.FixtureWallet invalid = new LegacyEosStructuredInteropDriver.FixtureWallet(key, "EOSwrong");
        assertThrows(IllegalArgumentException.class, () -> LegacyEosStructuredInteropDriver.wrapper(f,invalid));
        assertEquals(0,invalid.reads);
        LegacyEosStructuredInteropDriver.FixtureWallet mismatched = new LegacyEosStructuredInteropDriver.FixtureWallet(key, otherLabel);
        assertThrows(org.consenlabs.tokencore.wallet.model.TokenException.class, () -> LegacyEosStructuredInteropDriver.wrapper(f,mismatched));
        assertEquals(1,mismatched.reads);
        assertArrayEquals(new byte[32],mismatched.decrypted);
    }

    @Test void rejectsMalformedOrUnsupportedStructuredInputsBeforeAnyKeyDecryption() throws Exception {
        JsonNode transfer=inputs().get(0), create=inputs().get(3);
        for (String v:new String[]{"", "fixtureownerxxxx", "fixtureownerz", "INVALID", "....."}) reject(transfer,"creator",v);
        reject(transfer,"receiver","fixtureowner.");
        for(String v:new String[]{"0.0000 TST","-1 TST","1x2 TST","1.0 tst","1 ABCDEFGH",
                "1.0000000000000000000 TST","4611686018427387904 TST","1 TST extra"}) reject(transfer,"quantity",v);
        reject(transfer,"memo",String.join("",Collections.nCopies(257,"m")));
        reject(transfer,"memo",String.join("",Collections.nCopies(86,"合")));
        reject(transfer,"memo","legacy "+new String(Character.toChars(0x1f600)));
        reject(transfer,"memo",Character.toString((char)0xd800));
        reject(transfer,"chainId","aa");
        reject(transfer,"chainId",String.join("",Collections.nCopies(64,"z")));
        reject(transfer,"headMillis",-1);
        reject(transfer,"expirySeconds",-1);
        reject(transfer,"expirySeconds",Long.MAX_VALUE);
        reject(transfer,"lastBlock",0x1_0000_0000L);
        reject(transfer,"lastBlock",-1);
        reject(transfer,"refPrefix",-1);
        reject(transfer,"refPrefix",0x1_0000_0000L);
        reject(create,"newAccount","fixtureowner.");
        String key=create.path("newKey").asText();
        reject(create,"newKey",key.substring(0,key.length()-1)+(key.endsWith("1")?"2":"1"));
        reject(create,"newKey","PUB_K1_"+key.substring(3));
        reject(create,"newKey","EOSwrong");
        reject(create,"buyRam",-1);
        reject(create,"buyRam",0);
        reject(create,"buyRam",0x1_0000_0000L);
    }
}
