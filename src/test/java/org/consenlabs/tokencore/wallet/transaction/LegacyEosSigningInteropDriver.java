package org.consenlabs.tokencore.wallet.transaction;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.util.LinkedHashMap;
import java.util.Map;

/** Fixed public synthetic K1 scalar and digest fixtures only. No transactions, accounts or RPC. */
public final class LegacyEosSigningInteropDriver {
    private static final String[] KEYS = {
        "0000000000000000000000000000000000000000000000000000000000000007",
        "000000000000000000000000000000000000000000000000000000000000000b",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"
    };
    private static final String[] DIGESTS = {
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "dfd1e3a445b168872a2ad7c44839237545d475df5945f36bdcb820a1711df712",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    };

    public static Map<String,String> signed() {
        Map<String,String> signatures=new LinkedHashMap<>();
        for (int i=0;i<KEYS.length;i++) {
            byte[] secret=NumericUtil.hexToBytes(KEYS[i]);
            String wif=EOSKey.fromPrivate(secret).toBase58();
            for(int j=0;j<DIGESTS.length;j++) {
                byte[] digest=NumericUtil.hexToBytes(DIGESTS[j]);
                signatures.put("key-"+i+"-digest-"+j+"-raw", EOSSign.sign(digest,secret));
                signatures.put("key-"+i+"-digest-"+j+"-wif", EOSSign.sign(digest,wif));
            }
        }
        return signatures;
    }

    public static void main(String[] args) {
        signed().forEach((label,signature)->System.out.println(label+"\t"+signature));
    }
}
