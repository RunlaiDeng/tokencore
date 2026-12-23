package org.consenlabs.tokencore.wallet.transaction;

import org.junit.jupiter.api.Test;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** Byte-for-byte compatibility with the original official RC27 core JAR. All fixtures are synthetic. */
class LegacyBitcoinSigningCompatibilityTest {
    @Test void preservesAllSixInternalBitcoinEntryPoints() throws Exception {
        Map<String,String[]> expected=new LinkedHashMap<>();
        try(InputStream stream=getClass().getResourceAsStream("/bitcoin/legacy-rc27-compat.tsv")) {
            assertNotNull(stream);
            try(BufferedReader reader=new BufferedReader(new InputStreamReader(stream,StandardCharsets.UTF_8))) {
                String line;
                while((line=reader.readLine())!=null){
                    String[] row=line.split("\t",-1);
                    assertEquals(4,row.length);
                    assertNull(expected.put(row[0],row));
                }
            }
        }
        Map<String,TxSignResult> actual=LegacyBitcoinSigningInteropDriver.signed();
        assertEquals(7,expected.size());
        assertEquals(expected.keySet(),actual.keySet());
        expected.forEach((label,row)->{
            TxSignResult tx=actual.get(label);
            assertEquals(row[1],tx.getSignedTx(),label);
            assertEquals(row[2],tx.getTxHash(),label);
            if ("null".equals(row[3])) assertNull(tx.getWtxID(),label);
            else assertEquals(row[3],tx.getWtxID(),label);
        });
    }
}
