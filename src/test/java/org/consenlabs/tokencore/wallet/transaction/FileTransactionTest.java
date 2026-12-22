package org.consenlabs.tokencore.wallet.transaction;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.keystore.V3Keystore;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.model.Network;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class FileTransactionTest {
    // Offline fixture generated with @zondax/filecoin-signing-tools 2.4.1 (Rust/WASM).
    // Scalar 2 is public and must never hold funds.
    private static final String PUBLIC_KEY_FIXTURE_HEX =
            "0000000000000000000000000000000000000000000000000000000000000002";
    private static final byte[] KEY = NumericUtil.hexToBytes(PUBLIC_KEY_FIXTURE_HEX);
    private static final String FROM = "f1zq74sjmud64dhfowxkybc3sbw3abpcxbckglw6i";
    private static final String TO = "f17uoq6tp427uzv7fztkbsnn64iwotfrristwpryy";

    @Test
    void matchesIndependentCanonicalCborCidSigningDigestAndSignature() {
        FileTransaction tx = referenceTransaction();
        assertEquals("8a005501fd1d0f4dfcd7e99afcb99a8326b7dc459d32c6285501cc3fc925941fb83395d6bab0116e41b6c0178ae1"
                        + "0749008ac7230489e8000019d43144000100014200800040",
                NumericUtil.bytesToHex(tx.encodeUnsigned()));
        assertEquals("bafy2bzacebe7vpl7myh6hyhmmyta624tau5e5sup2mw6vi4vfvmakrfjx4p7q",
                tx.unsignedMessageCid());
        TxSignResult result = tx.sign(KEY);
        assertEquals("d06308ae32acd106477d7fb88b8cb538bf3384580e04d88ae492b21ea460c97e",
                result.getTxHash());
        assertEquals("j9ve42DVoabimRV+fwPkCC1xV+UquBIz389IsQoF8KMRQlaAzonCchCKaNz38JvbtcCWiEJO7cSXhDMlWegqhgA=",
                result.getSignedTx());
    }

    @Test
    void encodesZeroAmountsCanonicallyAndAcceptsLegacyPaddedSpelling() {
        String testFrom = "t" + FROM.substring(1);
        String testTo = "t" + TO.substring(1);
        FileTransaction tx = new FileTransaction(testFrom + "=", testTo, 0L)
                .withGas(0L, 1L, BigInteger.ZERO, BigInteger.ZERO);
        assertEquals("8a005501fd1d0f4dfcd7e99afcb99a8326b7dc459d32c6285501cc3fc925941fb83395d6bab0116e41b6c0178ae1"
                        + "00400140400040",
                NumericUtil.bytesToHex(tx.encodeUnsigned()));
        assertEquals("bafy2bzacedl2qujgt5hxmb4pnard2ngod22jv2cjz6bvahdlakzkekkn4etj6",
                tx.unsignedMessageCid());
        assertEquals("ys7zhkLUfesq1eSEAf2hZZBurb6+EFB4IpbVvkLbUOIWMx6Osxv3yNSqijSdC7cKiG4aKoCdxDYDGb9g8HlRYAE=",
                tx.sign(KEY).getSignedTx());
    }

    @Test
    void signsThroughTheLegacyWalletMethodWithRawKeystoreKey() {
        String password = "offline-fixture-not-a-real-password";
        Metadata metadata = new Metadata();
        metadata.setChainType(ChainType.FILECOIN);
        metadata.setNetwork(Network.MAINNET);
        metadata.setSource(Metadata.FROM_PRIVATE);
        Wallet wallet = new Wallet(V3Keystore.create(metadata, password, PUBLIC_KEY_FIXTURE_HEX));
        assertEquals(FROM + "=", wallet.getAddress());
        FileTransaction tx = referenceTransaction();
        assertEquals(tx.sign(KEY).getSignedTx(), tx.signTransaction("FILECOIN", password, wallet).getSignedTx());
    }

    @Test
    void rejectsBadChecksumCrossNetworkBadFeeAndWrongKey() {
        assertThrows(IllegalArgumentException.class,
                () -> new FileTransaction(FROM, "f1auoq6tp427uzv7fztkbsnn64iwotfrristwpryy", 0L));
        assertThrows(IllegalArgumentException.class,
                () -> new FileTransaction(FROM, "t" + TO.substring(1), 0L));
        assertThrows(IllegalArgumentException.class,
                () -> new FileTransaction(FROM, TO, 0L).withGas(0L, 1L, BigInteger.ZERO, BigInteger.ONE));
        assertThrows(IllegalStateException.class, () -> new FileTransaction(FROM, TO, 0L).encodeUnsigned());
        byte[] wrong = KEY.clone();
        wrong[31] = 3;
        assertThrows(IllegalArgumentException.class, () -> referenceTransaction().sign(wrong));
    }

    private static FileTransaction referenceTransaction() {
        return new FileTransaction(FROM, TO, new BigInteger("10000000000000000000"), 7L, 54321L,
                BigInteger.valueOf(65537), BigInteger.valueOf(128));
    }
}
