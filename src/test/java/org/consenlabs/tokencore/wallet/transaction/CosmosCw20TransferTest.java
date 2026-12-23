package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.CosmosAddressCreator;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class CosmosCw20TransferTest {
    private static final JsonNode DATA=fixture();
    private static final JsonNode MODERN=DATA.path("vectors").get(0);
    private static final JsonNode LEGACY=DATA.path("vectors").get(1);

    @Test
    void modernAndLegacyContractsWithFullUintBoundariesMatchIndependentSdk() {
        for(JsonNode v:DATA.path("vectors")){
            JsonNode c=v.path("case");
            String prefix=c.path("prefix").asText();
            CosmosAddressCreator addr=new CosmosAddressCreator(prefix);
            assertEquals(v.path("sender").asText(),addr.fromPrivateKey(key(2)));
            assertEquals(v.path("recipient").asText(),addr.fromPrivateKey(key(3)));
            assertEquals(v.path("contractPayloadHex").asText(),NumericUtil.bytesToHex(addr.decodeContractAddress(v.path("contract").asText())));
            CosmosCw20Transfer pay=make(v);
            assertEquals(v.path("json").asText(),new String(pay.encodeExecuteJson(),StandardCharsets.UTF_8));
            assertEquals(v.path("messageHex").asText(),NumericUtil.bytesToHex(pay.encodeMessage()));
            assertEquals(v.path("contract").asText(),pay.getTokenContract());
            assertEquals(v.path("recipient").asText(),pay.getRecipient());
            assertEquals(n(c,"amount"),pay.getTokenAmount());
            byte[] publicKey=key(2);
            TxSignResult signed=pay.sign(c.path("chainId").asText(),publicKey);
            assertArrayEquals(key(2),publicKey);
            assertEquals(v.path("raw").asText(),signed.getSignedTx());
            assertEquals(v.path("txHash").asText(),signed.getTxHash());
        }
    }

    @Test
    void accountAndContractAddressProfilesAreSeparateAndPaddingMustBeCanonical() {
        String modern=MODERN.path("contract").asText(),legacy=LEGACY.path("contract").asText();
        CosmosAddressCreator wasm=new CosmosAddressCreator("wasm"), juno=new CosmosAddressCreator("juno");
        assertEquals(32,wasm.decodeContractAddress(modern).length);
        assertEquals(20,juno.decodeContractAddress(legacy).length);
        assertThrows(IllegalArgumentException.class,()->wasm.decodeAddress(modern));
        assertThrows(IllegalArgumentException.class,()->wasm.decodeContractAddress(DATA.path("nonzeroPadding").asText()));
        assertThrows(IllegalArgumentException.class,()->wasm.decodeContractAddress(legacy));
        assertThrows(IllegalArgumentException.class,()->wasm.decodeContractAddress(modern.replaceFirst("wasm","Wasm")));
        assertThrows(IllegalArgumentException.class,()->wasm.decodeContractAddress(changeLast(modern)));
        assertThrows(IllegalArgumentException.class,()->wasm.decodeContractAddress(modern+"q"));
        assertThrows(IllegalArgumentException.class,()->wasm.decodeContractAddress(null));
    }

    @Test
    void refusesAmountOverflowMalformedIdentitiesAndWrongChainOrKey() {
        String token=MODERN.path("contract").asText(),recipient=MODERN.path("recipient").asText();
        String sender=MODERN.path("sender").asText();
        assertThrows(IllegalArgumentException.class,()->make(MODERN, sender, token, recipient, BigInteger.ZERO));
        assertThrows(IllegalArgumentException.class,()->make(MODERN, sender, token, recipient, BigInteger.ONE.negate()));
        assertThrows(IllegalArgumentException.class,()->make(MODERN, sender, token, recipient, BigInteger.ONE.shiftLeft(128)));
        assertThrows(IllegalArgumentException.class,()->make(MODERN, sender, token, recipient, null));
        assertThrows(IllegalArgumentException.class,()->make(MODERN, sender, recipient, recipient, BigInteger.ONE));
        assertThrows(IllegalArgumentException.class,()->make(MODERN, sender, sender, recipient, BigInteger.ONE));
        assertThrows(IllegalArgumentException.class,()->make(MODERN, sender, token, token, BigInteger.ONE));
        assertThrows(IllegalArgumentException.class,()->make(MODERN, token, token, recipient, BigInteger.ONE));
        assertThrows(IllegalArgumentException.class,()->make(MODERN, sender, LEGACY.path("contract").asText(), recipient, BigInteger.ONE));
        assertThrows(IllegalArgumentException.class,()->make(MODERN, sender, token, LEGACY.path("recipient").asText(), BigInteger.ONE));
        assertThrows(IllegalArgumentException.class,()->make(MODERN, sender, token, recipient+"\"", BigInteger.ONE));
        assertThrows(IllegalArgumentException.class,()->make(MODERN, sender, token, recipient,BigInteger.ONE).sign("wrong",key(2)));
        assertThrows(IllegalArgumentException.class,()->make(MODERN).sign(MODERN.path("case").path("chainId").asText(),key(3)));
        assertThrows(IllegalArgumentException.class,()->make(MODERN).sign(MODERN.path("case").path("chainId").asText(),new byte[32]));
    }

    @Test
    void exactCapabilitiesDoNotImplyArbitraryContractCallsOrBroadcast() {
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED,ChainCapabilities.describe(ChainType.COSMOS)
                .get(ChainCapabilities.Feature.COSMOS_CW20_TRANSFER));
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED,ChainCapabilities.describe(ChainType.COSMOS)
                .get(ChainCapabilities.Feature.TOKEN_TRANSFER));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED,ChainCapabilities.describe(ChainType.COSMOS)
                .get(ChainCapabilities.Feature.RPC_BROADCAST));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED,ChainCapabilities.describe(ChainType.ETHEREUM)
                .get(ChainCapabilities.Feature.COSMOS_CW20_TRANSFER));
    }

    private static CosmosCw20Transfer make(JsonNode v) {
        return make(v,v.path("sender").asText(),v.path("contract").asText(),v.path("recipient").asText(),n(v.path("case"),"amount"));
    }
    private static CosmosCw20Transfer make(JsonNode v,String sender,String token,String recipient,BigInteger amount) {
        JsonNode c=v.path("case");
        return new CosmosCw20Transfer(c.path("prefix").asText(),c.path("chainId").asText(),sender,token,recipient,amount,
                c.path("feeDenom").asText(),n(c,"fee"),n(c,"account"),n(c,"sequence"),n(c,"gas"),c.path("memo").asText(),n(c,"timeout"));
    }
    private static String changeLast(String s){return s.substring(0,s.length()-1)+(s.endsWith("q")?"p":"q");}
    private static BigInteger n(JsonNode c,String field){return new BigInteger(c.path(field).asText());}
    private static byte[] key(int n){byte[] b=new byte[32];b[31]=(byte)n;return b;}
    private static JsonNode fixture(){
        try(InputStream in=CosmosCw20TransferTest.class.getResourceAsStream("/cosmos-cw20/vector.json")){
            return new ObjectMapper().readTree(in);
        }catch(Exception e){throw new IllegalStateException(e);}
    }
}
