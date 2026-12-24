package org.consenlabs.tokencore.wallet.transaction;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.keystore.EOSKeystore;
import org.consenlabs.tokencore.wallet.keystore.V3Keystore;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class LegacyEosSigningCompatibilityTest {
    private static byte[] key(int ending) {
        byte[] bytes=new byte[32]; bytes[31]=(byte)ending; return bytes;
    }

    private Map<String,String> read(String fixture) throws Exception {
        Map<String,String> result=new LinkedHashMap<>();
        try(InputStream stream=getClass().getResourceAsStream("/eos/"+fixture)) {
            assertNotNull(stream);
            try(BufferedReader reader=new BufferedReader(new InputStreamReader(stream,StandardCharsets.UTF_8))){
                String line; while((line=reader.readLine())!=null){
                    String[] row=line.split("\t",-1);
                    assertEquals(2,row.length);
                    assertNull(result.put(row[0],row[1]));
                }
            }
        }
        return result;
    }

    @Test void bothLegacyPublicEntrypointsMatchCurrentIndependentAntelopeCanonicalSdk() throws Exception {
        Map<String,String> standard=read("antelope-k1-wharfkit-4.0.2.tsv");
        Map<String,String> legacy=read("antelope-k1-rc27.tsv");
        Map<String,String> actual=LegacyEosSigningInteropDriver.signed();
        assertEquals(36,standard.size());
        assertEquals(standard.keySet(),legacy.keySet());
        assertEquals(standard,actual);
        // Old nonce-selection policy was different. All old signatures in these
        // fixtures remain independently valid; do not claim byte continuity.
        int changed=0;
        for(String label:standard.keySet()){
            if(!standard.get(label).equals(legacy.get(label)))changed++;
            if(label.endsWith("-raw"))assertEquals(standard.get(label),standard.get(label.replace("-raw","-wif")));
        }
        assertEquals(36,changed);
    }

    @Test void rejectsInvalidK1ScalarsDigestsAndNonEosWifWhileRetainingCallerOwnedKey() {
        byte[] digest=NumericUtil.hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        byte[] raw=key(7), before=raw.clone();
        String standardWif=EOSKey.fromPrivate(raw).toBase58();
        assertEquals(EOSSign.sign(digest,raw),EOSSign.sign(digest,standardWif));
        assertArrayEquals(before,raw);
        assertThrows(IllegalArgumentException.class,()->EOSSign.sign(new byte[31],raw));
        assertThrows(IllegalArgumentException.class,()->EOSSign.sign(new byte[33],raw));
        assertThrows(IllegalArgumentException.class,()->EOSSign.sign(digest,new byte[0]));
        assertThrows(IllegalArgumentException.class,()->EOSSign.sign(digest,new byte[31]));
        assertThrows(IllegalArgumentException.class,()->EOSSign.sign(digest,new byte[33]));
        assertThrows(IllegalArgumentException.class,()->EOSSign.sign(digest,new byte[32]));
        assertThrows(IllegalArgumentException.class,()->EOSSign.sign(digest,NumericUtil.hexToBytes(
                "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")));
        assertThrows(IllegalArgumentException.class,()->EOSSign.sign(digest,new EOSKey(0xef,raw).toBase58()));
        byte[] compressedWifPayload=Arrays.copyOf(raw,33); compressedWifPayload[32]=1;
        assertThrows(IllegalArgumentException.class,()->EOSSign.sign(digest,new EOSKey(128,compressedWifPayload).toBase58()));
        String badWif=standardWif.substring(0,standardWif.length()-1)+(standardWif.endsWith("1")?"2":"1");
        assertThrows(RuntimeException.class,()->EOSSign.sign(digest,badWif));
        assertArrayEquals(before,raw);
    }

    @Test void deprecatedRawAndBothMultisignWrappersPreserveDigestContract() throws Exception {
        Map<String,String> expected=read("antelope-k1-wrapper-wharfkit-4.0.2.tsv");
        byte[] opaque=new byte[]{1,2,3,(byte)255}; // Not a serialized transaction.
        byte[] chain=new byte[32]; Arrays.fill(chain,(byte)0xa5);
        String chainId=NumericUtil.bytesToHex(chain);
        String rawHex=NumericUtil.bytesToHex(opaque);
        String firstWif=EOSKey.fromPrivate(key(7)).toBase58();
        V3Keystore oldStore=new V3Keystore(); oldStore.setVersion(V3Keystore.VERSION);
        AtomicInteger wifReads=new AtomicInteger(),rawReads=new AtomicInteger();
        Wallet legacy=new Wallet(oldStore){
            @Override public String exportPrivateKey(String password){wifReads.incrementAndGet();return firstWif;}
            @Override public byte[] decryptPrvKeyFor(String pub,String password){throw new AssertionError("Wrong key input contract");}
        };
        TxSignResult raw=new EOSTransaction(opaque.clone()).signTransaction(chainId,"fixture-only",legacy);
        assertEquals(expected.get("opaque-id"),raw.getTxHash());
        assertEquals(expected.get("signature-0"),raw.getSignedTx());

        EOSTransaction.ToSignObj one=new EOSTransaction.ToSignObj();
        one.setTxHex(rawHex);one.setPublicKeys(Collections.singletonList("fixture-0"));
        List<TxMultiSignResult> multiLegacy=new EOSTransaction(Collections.singletonList(one)).signTransactions(chainId,"fixture-only",legacy);
        assertEquals(1,multiLegacy.size());
        assertEquals(expected.get("opaque-id"),multiLegacy.get(0).getTxHash());
        assertEquals(Collections.singletonList(expected.get("signature-0")),multiLegacy.get(0).getSigned());
        assertEquals(2,wifReads.get());

        EOSKeystore multiStore=new EOSKeystore();multiStore.setVersion(10001); // EOSKeystore.VERSION in the immutable baseline
        Wallet multi=new Wallet(multiStore){
            @Override public byte[] decryptPrvKeyFor(String pub,String password){
                rawReads.incrementAndGet();
                if("fixture-0".equals(pub))return key(7);
                if("fixture-1".equals(pub))return key(11);
                throw new AssertionError("Unexpected synthetic label");
            }
            @Override public String exportPrivateKey(String password){throw new AssertionError("Wrong key input contract");}
        };
        EOSTransaction.ToSignObj two=new EOSTransaction.ToSignObj();
        two.setTxHex(rawHex);two.setPublicKeys(Arrays.asList("fixture-0","fixture-1"));
        List<TxMultiSignResult> multiRaw=new EOSTransaction(Collections.singletonList(two)).signTransactions(chainId,"fixture-only",multi);
        assertEquals(1,multiRaw.size());
        assertEquals(expected.get("opaque-id"),multiRaw.get(0).getTxHash());
        assertEquals(Arrays.asList(expected.get("signature-0"),expected.get("signature-1")),multiRaw.get(0).getSigned());
        assertEquals(2,rawReads.get());
    }
}
