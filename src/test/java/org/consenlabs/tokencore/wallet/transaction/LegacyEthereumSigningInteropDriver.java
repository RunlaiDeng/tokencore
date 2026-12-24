package org.consenlabs.tokencore.wallet.transaction;

import org.bitcoinj.core.ECKey;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.math.BigInteger;
import java.util.LinkedHashMap;
import java.util.Map;

/** Public synthetic keys and prehashed messages only. No transaction, wallet, or RPC. */
public final class LegacyEthereumSigningInteropDriver {
    private static final String[] DIGESTS = {
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "dfd1e3a445b168872a2ad7c44839237545d475df5945f36bdcb820a1711df712",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    };
    private static final String[] KEYS = {
        "0000000000000000000000000000000000000000000000000000000000000007",
        "000000000000000000000000000000000000000000000000000000000000000b",
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"
    };

    public static Map<String,SignatureData> signed() {
        Map<String,SignatureData> out = new LinkedHashMap<>();
        for (int key=0; key<KEYS.length; key++) {
            for (int message=0; message<DIGESTS.length; message++) {
                byte[] digest=NumericUtil.hexToBytes(DIGESTS[message]);
                for (boolean compressed : new boolean[] {true,false}) {
                    ECKey ec=ECKey.fromPrivate(new BigInteger(KEYS[key],16),compressed);
                    out.put("key-"+key+"-digest-"+message+(compressed?"-compressed":"-uncompressed"),
                            EthereumSign.signAsRecoverable(digest,ec));
                }
            }
        }
        return out;
    }

    public static void main(String[] args) {
        signed().forEach((label,sig)->System.out.println(label+"\t"+sig.toString()));
    }
}
