package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.address.BitcoinCashAddress;
import org.consenlabs.tokencore.wallet.address.BitcoinCashAddress.Network;
import org.consenlabs.tokencore.wallet.address.BitcoinCashAddress.Type;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.junit.jupiter.api.Test;

import static org.consenlabs.tokencore.wallet.address.BitcoinCashAddress.Network.*;
import static org.junit.jupiter.api.Assertions.*;

class BitcoinCashPaymentTest {
    private static final JsonNode DATA = fixture();
    private static final JsonNode EXACT = DATA.path("vectors").get(0);
    private static final String SENDER = EXACT.path("sender").asText(), RECIPIENT = EXACT.path("recipient").asText();
    private static final String SCRIPT = EXACT.path("senderScript").asText();
    private static final String FIRST = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

    @Test
    void signedSighashUtxosTransactionsMatchIndependentVmVectors() {
        for(JsonNode vector:DATA.path("vectors")) {
            JsonNode c=vector.path("case");
            Network network=network(c.path("prefix").asText());
            String sender=vector.path("sender").asText(),recipient=vector.path("recipient").asText();
            assertEquals(sender,BitcoinCashAddress.fromPrivateKey(network,key(2)).encode());
            BitcoinCashAddress decoded=BitcoinCashAddress.decode(network,recipient);
            assertEquals(recipient,decoded.encode());
            assertEquals(vector.path("recipientScript").asText(),NumericUtil.bytesToHex(decoded.lockingBytecode()));
            List<BitcoinCashPayment.Input> inputs=new ArrayList<>();
            for(JsonNode ref:c.path("refs")) inputs.add(new BitcoinCashPayment.Input(
                    ref.get(0).asText(),ref.get(1).asLong(),ref.get(2).asLong(),vector.path("senderScript").asText()));
            BitcoinCashPayment pay=new BitcoinCashPayment(network,inputs,sender,recipient,c.path("amount").asLong(),c.path("fee").asLong());
            inputs.clear(); // no change to reviewed signed intent
            byte[] seed=key(2);
            TxSignResult signed=pay.sign(network,seed);
            assertArrayEquals(key(2),seed);
            assertEquals(vector.path("hex").asText(),signed.getSignedTx(),c.path("label").asText());
            assertEquals(vector.path("txid").asText(),signed.getTxHash());
            assertEquals(vector.path("change").asLong(),pay.getChangeSatoshis());
            assertEquals(c.path("fee").asLong(),pay.getFeeSatoshis());
        }
    }

    @Test
    void matchesPublishedCashAddressVectorsAndRejectsUnsafeSpellingAndTokenTypes() {
        BitcoinCashAddress a=BitcoinCashAddress.decode(MAINNET,"bitcoincash:qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg2");
        assertEquals("76a914f5bf48b397dae70be82b3cca4793f8eb2b6cdac988ac",NumericUtil.bytesToHex(a.lockingBytecode()));
        assertEquals(Type.P2PKH,a.getType());
        BitcoinCashAddress b=BitcoinCashAddress.decode(TESTNET,"bchtest:pr6m7j9njldwwzlg9v7v53unlr4jkmx6eyvwc0uz5t");
        assertEquals("a914f5bf48b397dae70be82b3cca4793f8eb2b6cdac987",NumericUtil.bytesToHex(b.lockingBytecode()));
        assertEquals(Type.P2SH20,b.getType());
        assertEquals(SENDER,BitcoinCashAddress.decode(MAINNET,SENDER.toUpperCase(Locale.ROOT)).encode());
        assertThrows(IllegalArgumentException.class,()->BitcoinCashAddress.decode(TESTNET,SENDER));
        assertThrows(IllegalArgumentException.class,()->BitcoinCashAddress.decode(MAINNET,SENDER.substring(SENDER.indexOf(':')+1)));
        assertThrows(IllegalArgumentException.class,()->BitcoinCashAddress.decode(MAINNET,"1BoatSLRHtKNngkdXEeobR76b53LETtpyT"));
        assertThrows(IllegalArgumentException.class,()->BitcoinCashAddress.decode(MAINNET,SENDER.replace("bitcoincash","Bitcoincash")));
        assertThrows(IllegalArgumentException.class,()->BitcoinCashAddress.decode(MAINNET,SENDER.substring(0,SENDER.length()-1)+"q"));
        for(JsonNode v:DATA.path("reserved")) {
            assertThrows(IllegalArgumentException.class,()->BitcoinCashAddress.decode(MAINNET,v.asText()));
        }
        assertThrows(IllegalArgumentException.class,()->BitcoinCashAddress.fromHash(MAINNET,Type.P2SH32,new byte[20]));
    }

    @Test
    void refusesIncorrectNetworkSignerPreviousOutputsAndDustOrFeeOnEveryPath() {
        BitcoinCashPayment.Input one=new BitcoinCashPayment.Input(FIRST,7,100000,SCRIPT);
        BitcoinCashPayment pay=new BitcoinCashPayment(MAINNET,Collections.singletonList(one),SENDER,RECIPIENT,99000,1000);
        assertThrows(IllegalArgumentException.class,()->pay.sign(TESTNET,key(2)));
        assertThrows(IllegalArgumentException.class,()->pay.sign(MAINNET,key(3)));
        assertThrows(IllegalArgumentException.class,()->pay.sign(MAINNET,new byte[32]));
        assertThrows(IllegalArgumentException.class,()->new BitcoinCashPayment(MAINNET,Arrays.asList(one,one),SENDER,RECIPIENT,99000,1000));
        BitcoinCashPayment.Input alias=new BitcoinCashPayment.Input(FIRST.toUpperCase(Locale.ROOT),7,100000,SCRIPT);
        assertThrows(IllegalArgumentException.class,()->new BitcoinCashPayment(MAINNET,Arrays.asList(one,alias),SENDER,RECIPIENT,99000,1000));
        assertThrows(IllegalArgumentException.class,()->new BitcoinCashPayment(MAINNET,Collections.singletonList(one),SENDER,RECIPIENT,99001,1000));
        assertThrows(IllegalArgumentException.class,()->new BitcoinCashPayment(MAINNET,Collections.singletonList(one),SENDER,RECIPIENT,98999,1000));
        assertThrows(IllegalArgumentException.class,()->new BitcoinCashPayment(MAINNET,Collections.singletonList(one),SENDER,RECIPIENT,99000,0));
        assertThrows(IllegalArgumentException.class,()->new BitcoinCashPayment(MAINNET,Collections.singletonList(one),SENDER,RECIPIENT,599,1000));
        assertThrows(IllegalArgumentException.class,()->new BitcoinCashPayment(MAINNET,Collections.singletonList(one),RECIPIENT,SENDER,99000,1000));
        String scriptAddress=DATA.path("vectors").get(2).path("recipient").asText();
        assertThrows(IllegalArgumentException.class,()->new BitcoinCashPayment(MAINNET,Collections.singletonList(one),scriptAddress,RECIPIENT,99000,1000));
        assertThrows(IllegalArgumentException.class,()->new BitcoinCashPayment.Input(FIRST,0xffffffffL,1,SCRIPT));
        assertThrows(IllegalArgumentException.class,()->new BitcoinCashPayment.Input(FIRST,0,0,SCRIPT));
        assertThrows(IllegalArgumentException.class,()->new BitcoinCashPayment.Input(FIRST,0,1,"ef00000000000000000000000000000000000000000000000000000000000000000000"+SCRIPT));
        assertThrows(IllegalArgumentException.class,()->new BitcoinCashPayment.Input(FIRST,0,1,"00140000000000000000000000000000000000000000"));
        List<BitcoinCashPayment.Input> over=Arrays.asList(
                new BitcoinCashPayment.Input(FIRST,7,2_100_000_000_000_000L,SCRIPT),one);
        assertThrows(IllegalArgumentException.class,()->new BitcoinCashPayment(MAINNET,over,SENDER,RECIPIENT,99000,1000));
    }

    @Test
    void oldBitcoinSigningRoutesFailBeforePrivateKeyAccessOrInputMutationForBch() {
        ArrayList<BitcoinTransaction.UTXO> utxos=new ArrayList<>();
        BitcoinTransaction legacy=new BitcoinTransaction("not-used",0,3000,1000,utxos);
        Metadata bch=new Metadata(); bch.setChainType(ChainType.BITCOINCASH);
        Wallet locked=new Wallet(null) {
            @Override public Metadata getMetadata(){return bch;}
            @Override public byte[] decryptMainKey(String password){throw new AssertionError("Must not decrypt");}
            @Override public String exportPrivateKey(String password){throw new AssertionError("Must not export");}
        };
        assertThrows(IllegalArgumentException.class,()->legacy.signTransaction("BTC","ignore",locked));
        assertThrows(IllegalArgumentException.class,()->legacy.signUsdtTransaction("BTC","ignore",locked));
        assertThrows(IllegalArgumentException.class,()->legacy.signUsdtCollectTransaction("BTC","ignore",locked,locked,
                Collections.singletonList(new BitcoinTransaction.UTXO())));
        assertTrue(utxos.isEmpty());
        assertThrows(IllegalArgumentException.class,()->legacy.signUsdtSegWitTransaction("BTC","ignore",locked));
        assertThrows(IllegalArgumentException.class,()->legacy.signSegWitTransaction("BTC","ignore",locked));
        assertThrows(IllegalArgumentException.class,()->legacy.signMultiTransaction("BTC","ignore",Collections.singletonList(locked)));
        assertThrows(IllegalArgumentException.class,()->legacy.signTransaction("BCH","ignore",null));
    }

    @Test
    void capabilityIsExactToBchAndNotOtherUtxoChainsOrBroadcast() {
        ChainCapabilities.Feature feature=ChainCapabilities.Feature.BCH_P2PKH_UTXOS;
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED,ChainCapabilities.describe(ChainType.BITCOINCASH).get(feature));
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED,ChainCapabilities.describe(ChainType.BITCOINCASH).get(ChainCapabilities.Feature.BCH_CASHADDR));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED,ChainCapabilities.describe(ChainType.BITCOINCASH).get(ChainCapabilities.Feature.RPC_BROADCAST));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED,ChainCapabilities.describe(ChainType.BITCOINSV).get(feature));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED,ChainCapabilities.describe(ChainType.BITCOIN).get(feature));
    }

    private static Network network(String prefix) {
        return prefix.equals("bitcoincash")?MAINNET:prefix.equals("bchtest")?TESTNET:REGTEST;
    }
    private static byte[] key(int i){byte[] b=new byte[32];b[31]=(byte)i;return b;}
    private static JsonNode fixture() {
        try(InputStream in=BitcoinCashPaymentTest.class.getResourceAsStream("/bch/vector.json")) {
            return new ObjectMapper().readTree(in);
        } catch(Exception e){throw new IllegalStateException(e);}
    }
}
