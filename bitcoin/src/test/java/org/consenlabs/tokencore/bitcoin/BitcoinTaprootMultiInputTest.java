package org.consenlabs.tokencore.bitcoin;

import fr.acinq.bitcoin.ByteVector;
import fr.acinq.bitcoin.ByteVector32;
import fr.acinq.bitcoin.Crypto;
import fr.acinq.bitcoin.Transaction;
import fr.acinq.bitcoin.XonlyPublicKey;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Properties;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class BitcoinTaprootMultiInputTest {
    @Test
    void verifiesAllWitnessesAgainstIndependentBip341Digests() throws Exception {
        Properties p = fixture();
        for (String prefix : List.of("two.", "four.")) {
            byte[] key = scalar(1);
            BitcoinTaprootPsbt.SignedSpend result = BitcoinPsbtInteropDriver.sign(p, prefix, key);
            assertEquals(p.getProperty(prefix + "txid"), result.transactionId());
            assertEquals(Long.parseLong(p.getProperty(prefix + "fee")), result.feeSats());
            Transaction tx = Transaction.read(result.rawTransaction());
            int count = Integer.parseInt(p.getProperty(prefix + "count"));
            assertEquals(count, tx.txIn.size());
            for (int i = 0; i < count; i++) {
                List<ByteVector> witness = tx.txIn.get(i).witness.stack;
                assertEquals(1, witness.size());
                assertEquals(64, witness.get(0).size());
                byte[] script = BitcoinPsbtInteropDriver.hex(p, prefix + "input." + i + ".script");
                XonlyPublicKey output = new XonlyPublicKey(new ByteVector32(Arrays.copyOfRange(script, 2, 34)));
                assertTrue(Crypto.verifySignatureSchnorr(new ByteVector32(BitcoinPsbtInteropDriver.hex(
                        p, prefix + "input." + i + ".digest")), witness.get(0), output));
                assertFalse(Crypto.verifySignatureSchnorr(new ByteVector32(BitcoinPsbtInteropDriver.hex(
                        p, prefix + "input." + ((i + 1) % count) + ".digest")), witness.get(0), output));
            }
            assertEquals(1, key[31]);
        }
        assertEquals(260, BitcoinPsbtInteropDriver.hex(p, "four.unsigned").length);
        assertEquals(253, Byte.toUnsignedInt(BitcoinPsbtInteropDriver.hex(p, "four.psbt")[7]));
    }

    @Test
    void requiresOrderedExactOwnershipAndIndependentPrevouts() throws Exception {
        Properties p = fixture();
        List<BitcoinTaprootPsbt.TrustedPrevout> good = BitcoinPsbtInteropDriver.prevouts(p, "two.");
        List<BitcoinTaprootPsbt.TrustedPrevout> reversed = new ArrayList<>(good);
        Collections.reverse(reversed);
        reject(p, reversed, 2500);
        reject(p, List.of(good.get(0), good.get(0)), 2500);
        reject(p, List.of(good.get(0)), 2500);
        reject(p, List.of(good.get(0), good.get(1), good.get(0), good.get(1), good.get(0)), 2500);
        reject(p, Collections.emptyList(), 2500);
        reject(p, null, 2500);
        List<BitcoinTaprootPsbt.TrustedPrevout> nullSlot = new ArrayList<>(good);
        nullSlot.set(1, null);
        reject(p, nullSlot, 2500);
        for (String field : List.of("txid","vout","sats","script")) {
            Properties bad = copy(p);
            String k = "two.input.1." + field, v = bad.getProperty(k);
            if (field.equals("txid")) bad.setProperty(k, "ff" + v.substring(2));
            if (field.equals("vout")) bad.setProperty(k, Integer.toString(Integer.parseInt(v) + 1));
            if (field.equals("sats")) bad.setProperty(k, Long.toString(Long.parseLong(v) + 1));
            if (field.equals("script")) bad.setProperty(k, v.substring(0, v.length() - 2) + "00");
            reject(p, BitcoinPsbtInteropDriver.prevouts(bad, "two."), 2500);
        }
        Properties over = copy(p);
        over.setProperty("two.input.0.sats","2100000000000000");
        over.setProperty("two.input.1.sats","2100000000000000");
        reject(p, BitcoinPsbtInteropDriver.prevouts(over,"two."),2500);
    }

    @Test
    void enforcesFeesReviewedBytesAndLegacyLimits() throws Exception {
        Properties p = fixture();
        byte[] psbt = BitcoinPsbtInteropDriver.hex(p, "two.psbt");
        byte[] unsigned = BitcoinPsbtInteropDriver.hex(p, "two.unsigned");
        List<BitcoinTaprootPsbt.TrustedPrevout> good = BitcoinPsbtInteropDriver.prevouts(p, "two.");
        reject(p,good,2499); reject(p,good,-1); reject(p,good,333334);
        assertThrows(IllegalArgumentException.class, () -> BitcoinTaprootPsbt.signReviewedInputs(psbt,unsigned,good,2500,scalar(2)));
        byte[] changed = unsigned.clone(); changed[changed.length-1] = 1;
        assertThrows(IllegalArgumentException.class, () -> BitcoinTaprootPsbt.signReviewedInputs(psbt,changed,good,2500,scalar(1)));
        assertThrows(IllegalArgumentException.class, () -> BitcoinTaprootPsbt.signReviewed(
                psbt,unsigned,p.getProperty("two.input.0.txid"),3,111111,2500,scalar(1)));
        byte[] script=BitcoinPsbtInteropDriver.hex(p,"two.input.0.script");
        BitcoinTaprootPsbt.TrustedPrevout immutable=new BitcoinTaprootPsbt.TrustedPrevout(p.getProperty("two.input.0.txid"),3,111111,script);
        Arrays.fill(script,(byte)0);
        assertEquals(2500,BitcoinTaprootPsbt.signReviewedInputs(psbt,unsigned,List.of(immutable,good.get(1)),2500,scalar(1)).feeSats());
    }

    @Test
    void rejectsUnknownDuplicateNoncanonicalAndNonDefaultInputMetadata() throws Exception {
        Properties p = fixture();
        byte[] psbt = BitcoinPsbtInteropDriver.hex(p,"two.psbt");
        String value = p.getProperty("two.psbt");
        int first = 8 + Byte.toUnsignedInt(psbt[7]) + 1;
        int secondEnd = mapEnd(psbt,mapEnd(psbt,first)+1);
        for (String field : List.of("01030401000000", "011320"+"00".repeat(32),
                "011720"+"00".repeat(32), "01fc0100")) {
            rejectsPsbt(p, insert(value,secondEnd,field));
        }
        rejectsPsbt(p,value+"00");
        rejectsPsbt(p,value.substring(0,value.length()-2));
        rejectsPsbt(p,value.substring(0,14)+"fd"+value.substring(14,16)+"00"+value.substring(16));
        rejectsPsbt(p,insert(value,first-1,"01fb0402000000"));
    }

    private static int mapEnd(byte[] bytes,int pos) {
        while(bytes[pos]!=0) {
            pos += 1+Byte.toUnsignedInt(bytes[pos]);
            pos += 1+Byte.toUnsignedInt(bytes[pos]);
        }
        return pos;
    }

    private static String insert(String src,int offset,String item) {
        return src.substring(0,offset*2)+item+src.substring(offset*2);
    }

    private static void rejectsPsbt(Properties p,String altered) {
        assertThrows(IllegalArgumentException.class,()->BitcoinTaprootPsbt.signReviewedInputs(
                BitcoinPsbtInteropDriver.decodeHex(altered),BitcoinPsbtInteropDriver.hex(p,"two.unsigned"),
                BitcoinPsbtInteropDriver.prevouts(p,"two."),2500,scalar(1)));
    }

    private static void reject(Properties p,List<BitcoinTaprootPsbt.TrustedPrevout> prevouts,long fee) {
        assertThrows(IllegalArgumentException.class,()->BitcoinTaprootPsbt.signReviewedInputs(
                BitcoinPsbtInteropDriver.hex(p,"two.psbt"),BitcoinPsbtInteropDriver.hex(p,"two.unsigned"),prevouts,fee,scalar(1)));
    }

    private static byte[] scalar(int n) { byte[] key=new byte[32]; key[31]=(byte)n; return key; }

    private static Properties copy(Properties p) { Properties a=new Properties(); a.putAll(p); return a; }

    private static Properties fixture() throws Exception {
        Properties p=new Properties();
        try (InputStream in=BitcoinTaprootMultiInputTest.class.getResourceAsStream("/taproot-multi-sdk.properties")) { p.load(in); }
        return p;
    }
}
