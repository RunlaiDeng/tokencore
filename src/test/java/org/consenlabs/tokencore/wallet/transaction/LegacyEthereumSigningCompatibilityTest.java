package org.consenlabs.tokencore.wallet.transaction;

import org.bitcoinj.core.ECKey;
import org.bitcoinj.core.Sha256Hash;
import org.bitcoinj.crypto.EncryptedData;
import org.bitcoinj.crypto.KeyCrypterScrypt;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

class LegacyEthereumSigningCompatibilityTest {
    private static final String ORDINARY="key-0-digest-1-compressed";
    private static final byte[] DIGEST=NumericUtil.hexToBytes(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    private Map<String,String> read(String fixture) throws Exception {
        Map<String,String> result=new LinkedHashMap<>();
        try(InputStream stream=getClass().getResourceAsStream("/ethereum/"+fixture)) {
            assertNotNull(stream);
            try(BufferedReader reader=new BufferedReader(new InputStreamReader(stream,StandardCharsets.UTF_8))){
                String line;
                while((line=reader.readLine())!=null){
                    String[] row=line.split("\t",-1);
                    assertEquals(2,row.length);
                    assertNull(result.put(row[0],row[1]));
                }
            }
        }
        return result;
    }

    @Test void ordinarySoftwareKeysMatchIndependentRfc6979OracleAndLegacyExceptOrderBoundary() throws Exception {
        Map<String,String> standard=read("legacy-evm-rfc6979-oracle.tsv");
        Map<String,String> legacy=read("legacy-evm-rc27.tsv");
        Map<String,SignatureData> actual=LegacyEthereumSigningInteropDriver.signed();
        assertEquals(36,standard.size());
        assertEquals(standard.keySet(),legacy.keySet());
        assertEquals(standard.keySet(),actual.keySet());
        int unchanged=0,boundary=0;
        for(Map.Entry<String,SignatureData> row:actual.entrySet()){
            String label=row.getKey(), actualBytes=row.getValue().toString();
            assertEquals(standard.get(label),actualBytes,label);
            if(label.contains("-digest-4-")) {
                assertNotEquals(legacy.get(label),actualBytes,label);
                assertEquals(standard.get(label.replace("-digest-4-","-digest-0-")),actualBytes,label);
                boundary++;
            } else {
                assertEquals(legacy.get(label),actualBytes,label);
                unchanged++;
            }
        }
        assertEquals(30,unchanged);
        assertEquals(6,boundary);
    }

    @Test void preservesDelegatedSigningWithoutExportingOrDecryptingExternalKey() throws Exception {
        String expected=read("legacy-evm-rfc6979-oracle.tsv").get(ORDINARY);
        ECKey publicKey=ECKey.fromPrivate(BigInteger.valueOf(7));
        AtomicInteger calls=new AtomicInteger();
        // The caller supplies a non-exportable signer that happens to report that it has
        // access to private material remotely. The overload must call its signer contract.
        ECKey delegated=new ECKey(null,publicKey.getPubKeyPoint()) {
            @Override public boolean hasPrivKey(){return true;}
            @Override public BigInteger getPrivKey(){throw new AssertionError("Must not export delegated key");}
            @Override public byte[] getPrivKeyBytes(){throw new AssertionError("Must not export delegated key bytes");}
            @Override public byte[] getSecretBytes(){throw new AssertionError("Must not export delegated secret");}
            @Override public ECKey.ECDSASignature sign(Sha256Hash digest){
                assertArrayEquals(DIGEST,digest.getBytes());
                calls.incrementAndGet();
                return new ECKey.ECDSASignature(new BigInteger(expected.substring(0,64),16),
                        new BigInteger(expected.substring(64,128),16));
            }
        };
        assertEquals(expected,EthereumSign.signAsRecoverable(DIGEST,delegated).toString());
        assertEquals(1,calls.get());
    }

    @Test void preservesLockedAndWatchOnlyErrorsAndChecksDigestLengthAndRecordedPublicKey() {
        ECKey ordinary=ECKey.fromPrivate(BigInteger.valueOf(7));
        ECKey watchOnly=ECKey.fromPublicOnly(ordinary.getPubKey());
        assertThrows(ECKey.MissingPrivateKeyException.class,
                ()->EthereumSign.signAsRecoverable(DIGEST,watchOnly));
        ECKey locked=ECKey.fromEncrypted(new EncryptedData(new byte[16],new byte[32]),
                new KeyCrypterScrypt(),ordinary.getPubKey());
        assertThrows(ECKey.KeyIsEncryptedException.class,
                ()->EthereumSign.signAsRecoverable(DIGEST,locked));
        assertThrows(IllegalArgumentException.class,
                ()->EthereumSign.signAsRecoverable(new byte[31],ordinary));
        assertThrows(IllegalArgumentException.class,
                ()->EthereumSign.signAsRecoverable(new byte[33],ordinary));
        ECKey other=ECKey.fromPrivate(BigInteger.valueOf(11));
        ECKey inconsistent=ECKey.fromPrivateAndPrecalculatedPublic(ordinary.getPrivKeyBytes(),other.getPubKey());
        assertThrows(RuntimeException.class,()->EthereumSign.signAsRecoverable(DIGEST,inconsistent));
    }
}
