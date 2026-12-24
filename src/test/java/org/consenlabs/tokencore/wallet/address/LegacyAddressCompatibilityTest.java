package org.consenlabs.tokencore.wallet.address;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.bitcoinj.core.Base58;
import org.bitcoinj.core.NetworkParameters;
import org.bitcoinj.core.Sha256Hash;
import org.bitcoinj.params.MainNetParams;
import org.bitcoinj.params.TestNet3Params;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.model.TokenException;
import org.consenlabs.tokencore.wallet.transaction.EOSKey;
import org.consenlabs.tokencore.wallet.validators.WIFValidator;
import org.junit.jupiter.api.Test;
import java.io.InputStream;
import java.util.Arrays;
import static org.junit.jupiter.api.Assertions.*;

class LegacyAddressCompatibilityTest {
    private static JsonNode fixtures() throws Exception {
        try(InputStream in=LegacyAddressCompatibilityTest.class.getResourceAsStream("/bitcoin/legacy-key-address-vectors.json")){
            assertNotNull(in);
            return new ObjectMapper().readTree(in);
        }
    }

    @Test void ordinaryAndBoundaryPublicEntriesMatchIndependentLibauthAndWharfkit() throws Exception {
        int count=0;
        for(JsonNode f:fixtures()){
            JsonNode actual=LegacyAddressInteropDriver.derive(f);
            assertEquals(f.path("address").asText(),actual.path("addressText").asText());
            assertEquals(f.path("address").asText(),actual.path("addressBytes").asText());
            assertEquals(f.path("address").asText(),actual.path("addressWif").asText());
            assertEquals(f.path("uncompressedAddress").asText(),actual.path("addressUncompressed").asText());
            assertEquals(f.path("nested").asText(),actual.path("nestedText").asText());
            assertEquals(f.path("nested").asText(),actual.path("nestedBytes").asText());
            assertEquals(f.path("nested").asText(),actual.path("nestedWif").asText());
            assertEquals(f.path("wif").asText(),actual.path("checkWif").asText());
            assertEquals(f.path("eos").asText(),actual.path("eosRaw").asText());
            assertEquals(f.path("eos").asText(),actual.path("eosWif").asText());
            count+=10;
        }
        assertEquals(60,count);
    }

    @Test void actualEncryptedWifBoundaryImportSignsOnlyTheSyntheticReviewedInput() throws Exception {
        JsonNode vectors=fixtures();
        org.consenlabs.tokencore.wallet.transaction.TxSignResult tx =
                LegacyAddressInteropDriver.syntheticBoundaryPayment(vectors.get(1),vectors.get(3));
        assertNotNull(tx.getSignedTx());
        assertEquals(64,tx.getTxHash().length());
        assertEquals(tx.getTxHash(),NumericUtil.beBigEndianHex(NumericUtil.bytesToHex(Sha256Hash.hashTwice(
                NumericUtil.hexToBytes(tx.getSignedTx())))));
    }

    @Test void preservesShortUnsignedLegacyScalarsButRejectsInvalidUint256Domain() throws Exception {
        JsonNode f=fixtures().get(2); // synthetic scalar 7, mainnet
        BitcoinAddressCreator legacy=new BitcoinAddressCreator(MainNetParams.get());
        SegWitBitcoinAddressCreator nested=new SegWitBitcoinAddressCreator(MainNetParams.get());
        assertEquals(f.path("address").asText(),legacy.fromPrivateKey("07"));
        assertEquals(f.path("address").asText(),legacy.fromPrivateKey(new byte[]{7}));
        assertEquals(f.path("nested").asText(),nested.fromPrivateKey("0x7"));
        assertEquals(f.path("nested").asText(),nested.fromPrivateKey(new byte[]{7}));
        byte[] scalar=NumericUtil.hexToBytes(f.path("key").asText()), copy=scalar.clone();
        assertEquals(f.path("address").asText(),legacy.fromPrivateKey(scalar));
        assertArrayEquals(copy,scalar);
        for(String invalid:new String[]{"0","xyz","fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
                "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142","ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}){
            assertThrows(IllegalArgumentException.class,()->legacy.fromPrivateKey(invalid));
            assertThrows(IllegalArgumentException.class,()->nested.fromPrivateKey(invalid));
        }
        assertThrows(IllegalArgumentException.class,()->legacy.fromPrivateKey(new byte[33]));
        assertThrows(IllegalArgumentException.class,()->nested.fromPrivateKey(new byte[0]));
        assertThrows(IllegalArgumentException.class,()->EOSKey.privateToPublicKey(new byte[32]));
        assertThrows(IllegalArgumentException.class,()->EOSKey.privateToPublicKey(NumericUtil.hexToBytes("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")));
    }

    private static String checked(byte[] payload) {
        byte[] value=Arrays.copyOf(payload,payload.length+4);
        System.arraycopy(Sha256Hash.hashTwice(payload),0,value,payload.length,4);
        return Base58.encode(value);
    }

    @Test void rejectsWrongNetworkChecksumCompressionAndOutOfRangeWifBeforeDerivation() throws Exception {
        JsonNode f=fixtures().get(0); // scalar 1
        NetworkParameters main=MainNetParams.get(), test=TestNet3Params.get();
        String wif=f.path("wif").asText(), uncompressed=f.path("uncompressedWif").asText();
        BitcoinAddressCreator legacy=new BitcoinAddressCreator(main);
        SegWitBitcoinAddressCreator nested=new SegWitBitcoinAddressCreator(main);
        assertThrows(TokenException.class,()->new WIFValidator(wif,test,true).validate());
        assertThrows(TokenException.class,()->new WIFValidator(uncompressed,main,true).validate());
        assertThrows(TokenException.class,()->nested.fromPrivateKey(uncompressed));
        String invalidChecksum=wif.substring(0,wif.length()-1)+(wif.endsWith("1")?"2":"1");
        assertThrows(TokenException.class,()->new WIFValidator(invalidChecksum,main).validate());
        assertThrows(IllegalArgumentException.class,()->legacy.fromPrivateKey(invalidChecksum));
        byte[] payload=new byte[34];payload[0]=(byte)128;payload[32]=7;payload[33]=2;
        assertThrows(TokenException.class,()->new WIFValidator(checked(payload),main).validate());
        payload[33]=1;payload[32]=0;
        assertThrows(TokenException.class,()->new WIFValidator(checked(payload),main).validate());
        byte[] order=NumericUtil.hexToBytes("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        System.arraycopy(order,0,payload,1,32);
        assertThrows(TokenException.class,()->new WIFValidator(checked(payload),main).validate());
    }
}
