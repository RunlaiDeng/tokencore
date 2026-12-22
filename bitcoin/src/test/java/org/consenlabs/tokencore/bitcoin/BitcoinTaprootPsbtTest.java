package org.consenlabs.tokencore.bitcoin;

import fr.acinq.bitcoin.ByteVector32;
import fr.acinq.bitcoin.Crypto;
import fr.acinq.bitcoin.Transaction;
import fr.acinq.bitcoin.XonlyPublicKey;
import org.junit.jupiter.api.Test;
import java.util.Arrays;
import static org.junit.jupiter.api.Assertions.*;

class BitcoinTaprootPsbtTest {
    // Official BIP 86 test position m/86'/0'/0'/0/0; these are public values.
    private static final String BIP86_INTERNAL = "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115";
    private static final String BIP86_SCRIPT = "5120a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c";
    // bitcoinjs-lib 7.0.5 on a synthetic, nonexistent prevout; no node is contacted.
    private static final String TXID = String.join("", java.util.Collections.nCopies(32, "12"));
    private static final String UNSIGNED = "020000000112121212121212121212121212121212121212121212121212121212121212120100000000ffffffff01987f010000000000225120cafd90c7026f0b6ab98df89490d02732881f2f4b5900856358dddff4679c2ffb00000000";
    private static final String PSBT = "70736274ff01005e" + UNSIGNED
            + "0001012ba086010000000000225120da4710964f7852695de2da025290e24af6d8c281de5a0b902b7135fd9fd74d2101172079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f817980000";
    private static final String EXPECTED_TXID = "b97083cbc2134a9068474dacf57f211027458927c2d23b330360f9e383caa0b4";
    private static final String BIP341_DIGEST = "505f1472e91d1fe04a5e26294e6485786363f12bb04a0093e1452dd14733f6e0";
    private static final String OUTPUT_KEY = "da4710964f7852695de2da025290e24af6d8c281de5a0b902b7135fd9fd74d21";

    @Test
    void matchesBip86PublishedPublicOutputScript() {
        assertArrayEquals(hex(BIP86_SCRIPT), BitcoinTaprootPsbt.bip86OutputScript(hex(BIP86_INTERNAL)));
        assertThrows(IllegalArgumentException.class, () -> BitcoinTaprootPsbt.bip86OutputScript(new byte[33]));
    }

    @Test
    void finalizesTheReviewedPsbtAndVerifiesAgainstIndependentBip341Digest() {
        byte[] key = scalar(1);
        BitcoinTaprootPsbt.SignedSpend result = sign(PSBT, UNSIGNED, TXID, 1, 100_000, 1_800, key);
        assertEquals(EXPECTED_TXID, result.transactionId());
        assertEquals(1_800, result.feeSats());
        Transaction signed = Transaction.read(result.rawTransaction());
        assertEquals(1, signed.txIn.size());
        assertEquals(1, signed.txIn.get(0).witness.stack.size());
        assertEquals(64, signed.txIn.get(0).witness.stack.get(0).size());
        assertEquals(98_200, signed.txOut.get(0).amount.toLong());
        assertTrue(Crypto.verifySignatureSchnorr(new ByteVector32(hex(BIP341_DIGEST)),
                signed.txIn.get(0).witness.stack.get(0), new XonlyPublicKey(new ByteVector32(hex(OUTPUT_KEY)))));
        assertEquals(1, key[31], "The caller retains the original key buffer");
        byte[] copy = result.rawTransaction();
        copy[0] ^= 1;
        assertNotEquals(copy[0], result.rawTransaction()[0]);
    }

    @Test
    void rejectsAnUnreviewedTransactionOrAConflictingTrustedPrevout() {
        String changed = UNSIGNED.substring(0, UNSIGNED.length() - 2) + "01";
        assertThrows(IllegalArgumentException.class, () -> sign(PSBT, changed, TXID, 1, 100_000, 1_800, scalar(1)));
        assertThrows(IllegalArgumentException.class, () -> sign(PSBT, UNSIGNED, "13" + TXID.substring(2), 1, 100_000, 1_800, scalar(1)));
        assertThrows(IllegalArgumentException.class, () -> sign(PSBT, UNSIGNED, TXID, 2, 100_000, 1_800, scalar(1)));
        assertThrows(IllegalArgumentException.class, () -> sign(PSBT, UNSIGNED, TXID, 1, 100_001, 1_800, scalar(1)));
    }

    @Test
    void rejectsWrongKeyAndExcessiveFee() {
        assertThrows(IllegalArgumentException.class, () -> sign(PSBT, UNSIGNED, TXID, 1, 100_000, 1_799, scalar(1)));
        assertThrows(IllegalArgumentException.class, () -> sign(PSBT, UNSIGNED, TXID, 1, 100_000, 1_800, scalar(2)));
        assertThrows(IllegalArgumentException.class, () -> sign(PSBT, UNSIGNED, TXID, 1, 100_000, 1_800, scalar(0)));
        assertThrows(IllegalArgumentException.class, () -> sign(PSBT, UNSIGNED, TXID, 1, 100_000, 1_800, new byte[33]));
    }

    @Test
    void rejectsExtraPsbtFieldsTrailingBytesAndNonDefaultSighash() {
        String insertedSighash = "01030401000000";
        String altered = PSBT.substring(0, PSBT.length() - 4) + insertedSighash + "0000";
        assertThrows(IllegalArgumentException.class, () -> sign(altered, UNSIGNED, TXID, 1, 100_000, 1_800, scalar(1)));
        assertThrows(IllegalArgumentException.class, () -> sign(PSBT + "00", UNSIGNED, TXID, 1, 100_000, 1_800, scalar(1)));
        assertThrows(IllegalArgumentException.class, () -> sign(PSBT.substring(0, 16), UNSIGNED, TXID, 1, 100_000, 1_800, scalar(1)));
        byte[] oversized = Arrays.copyOf(hex(PSBT), 4097);
        assertThrows(IllegalArgumentException.class, () ->
                BitcoinTaprootPsbt.signReviewed(oversized, hex(UNSIGNED), TXID, 1, 100_000, 1_800, scalar(1)));
    }

    private static BitcoinTaprootPsbt.SignedSpend sign(String psbt, String unsigned, String txid, long vout,
            long value, long fee, byte[] scalar) {
        return BitcoinTaprootPsbt.signReviewed(hex(psbt), hex(unsigned), txid, vout, value, fee, scalar);
    }

    private static byte[] scalar(int lastByte) {
        byte[] key = new byte[32];
        key[31] = (byte) lastByte;
        return key;
    }

    private static byte[] hex(String input) {
        byte[] output = new byte[input.length() / 2];
        for (int i = 0; i < output.length; i++) {
            output[i] = (byte) Integer.parseInt(input.substring(2 * i, 2 * i + 2), 16);
        }
        return output;
    }
}
