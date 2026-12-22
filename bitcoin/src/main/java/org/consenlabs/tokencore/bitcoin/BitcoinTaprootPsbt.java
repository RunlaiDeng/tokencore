package org.consenlabs.tokencore.bitcoin;

import fr.acinq.bitcoin.ByteVector;
import fr.acinq.bitcoin.ByteVector32;
import fr.acinq.bitcoin.Crypto;
import fr.acinq.bitcoin.PrivateKey;
import fr.acinq.bitcoin.Script;
import fr.acinq.bitcoin.ScriptWitness;
import fr.acinq.bitcoin.SigHash;
import fr.acinq.bitcoin.Transaction;
import fr.acinq.bitcoin.TxId;
import fr.acinq.bitcoin.TxOut;
import fr.acinq.bitcoin.XonlyPublicKey;
import fr.acinq.bitcoin.psbt.Input;
import fr.acinq.bitcoin.psbt.Psbt;
import fr.acinq.bitcoin.utils.Either;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Offline signer for an independently reviewed, bounded BIP86 key-path PSBTv0. Other PSBT formats, sighashes and script paths are deliberately rejected.
 */
public final class BitcoinTaprootPsbt {
    private static final byte[] MAGIC = new byte[]{0x70, 0x73, 0x62, 0x74, (byte) 0xff};
    private static final int MAX_INPUTS = 4;
    private static final int MAX_UNSIGNED_BYTES = 260; // Four inputs, two P2TR outputs, no witness.
    private static final long MAX_MONEY = 21_000_000L * 100_000_000L;
    private static final SecureRandom RANDOM = new SecureRandom();

    private BitcoinTaprootPsbt() {}

    /** Derives the output script for a BIP86 x-only internal public key. */
    public static byte[] bip86OutputScript(byte[] internalPublicKey) {
        if (internalPublicKey == null || internalPublicKey.length != 32) {
            throw new IllegalArgumentException("Expected a 32-byte x-only Bitcoin internal key");
        }
        try {
            XonlyPublicKey internal = new XonlyPublicKey(new ByteVector32(internalPublicKey.clone()));
            return Script.write(Script.pay2tr(internal, Crypto.TaprootTweak.KeyPathTweak.INSTANCE));
        } catch (RuntimeException ex) {
            throw new IllegalArgumentException("Invalid BIP86 internal public key");
        }
    }

    /**
     * Signs and locally verifies exactly the reviewed unsigned transaction.
     * The trusted previous output's txid/vout/value must be obtained independently
     * of the PSBT, on the intended network. The caller must confirm outputs and change
     * before passing the reviewed bytes. No node, fee estimation or broadcast.
     * The caller owns and clears the 32-byte secret after use.
     */
    public static SignedSpend signReviewed(byte[] psbtBytes, byte[] unsignedReviewed, String trustedTxid,
            long trustedVout, long trustedSats, long maxFeeSats, byte[] scalar) {
        // Preserve the old single-input entry point, deriving its expected script from the supplied key.
        return signBounded(psbtBytes, unsignedReviewed,
                Collections.singletonList(new TrustedPrevout(trustedTxid, trustedVout, trustedSats, null, true)),
                maxFeeSats, scalar);
    }

    /**
     * Signs one to four reviewed BIP86 inputs owned by the same supplied internal key.
     * Obtain the trusted prevouts separately, on the intended network, and give them in exact input order.
     * Review all outputs and the fee cap before signing; this method never queries or broadcasts.
     */
    public static SignedSpend signReviewedInputs(byte[] psbtBytes, byte[] unsignedReviewed,
            List<TrustedPrevout> trustedPrevouts, long maxFeeSats, byte[] scalar) {
        if (trustedPrevouts == null || trustedPrevouts.isEmpty() || trustedPrevouts.size() > MAX_INPUTS) {
            throw new IllegalArgumentException("Expected one to four independently trusted Bitcoin prevouts");
        }
        List<TrustedPrevout> approved = new ArrayList<>(trustedPrevouts.size());
        for (TrustedPrevout prevout : trustedPrevouts) {
            if (prevout == null || prevout.script == null || approved.size() == MAX_INPUTS) {
                throw new IllegalArgumentException("Each approved input must have an independently trusted P2TR script");
            }
            approved.add(prevout);
        }
        return signBounded(psbtBytes, unsignedReviewed, approved, maxFeeSats, scalar);
    }

    private static SignedSpend signBounded(byte[] psbtBytes, byte[] unsignedReviewed, List<TrustedPrevout> approved,
            long maxFeeSats, byte[] scalar) {
        if (psbtBytes == null || psbtBytes.length > 4096 || unsignedReviewed == null
                || unsignedReviewed.length > MAX_UNSIGNED_BYTES || approved.isEmpty() || approved.size() > MAX_INPUTS
                || maxFeeSats < 0 || scalar == null || scalar.length != 32) {
            throw new IllegalArgumentException("Invalid reviewed Bitcoin transaction bounds");
        }
        long totalIn = 0;
        Set<String> distinct = new HashSet<>();
        for (TrustedPrevout prevout : approved) {
            if (!distinct.add(prevout.txid + ':' + prevout.vout) || prevout.value > MAX_MONEY - totalIn) {
                throw new IllegalArgumentException("Duplicate Bitcoin outpoint or total input amount exceeds MAX_MONEY");
            }
            totalIn += prevout.value;
        }
        if (maxFeeSats > totalIn) throw new IllegalArgumentException("Fee cap exceeds the reviewed input total");

        byte[] reviewed = unsignedReviewed.clone();
        byte[] psbtInput = psbtBytes.clone();
        int outputCount = checkUnsignedShape(reviewed, approved.size());
        checkMaps(psbtInput, reviewed, approved.size(), outputCount);
        Psbt psbt;
        try {
            psbt = right(Psbt.read(psbtInput), "Invalid PSBT");
        } catch (RuntimeException ex) {
            throw new IllegalArgumentException("Invalid PSBT");
        }
        Transaction tx = psbt.global.tx;
        if (psbt.global.version != 0 || (tx.version != 1 && tx.version != 2)
                || !Arrays.equals(reviewed, Transaction.write(tx)) || tx.txIn.size() != approved.size()
                || psbt.inputs.size() != approved.size() || tx.txOut.size() != outputCount) {
            throw new IllegalArgumentException("PSBT does not match the reviewed Bitcoin transaction");
        }
        long totalOut = 0;
        for (TxOut out : tx.txOut) {
            long amount = out.amount.toLong();
            if (!Script.isPay2tr(out.publicKeyScript.toByteArray())
                    && !Script.isPay2wpkh(out.publicKeyScript.toByteArray())) {
                throw new IllegalArgumentException("Only explicit P2TR and P2WPKH destinations are supported");
            }
            if (amount <= 0 || amount > totalIn - totalOut) {
                throw new IllegalArgumentException("Output amount exceeds the trusted inputs");
            }
            totalOut += amount;
        }
        long actualFee = totalIn - totalOut;
        if (actualFee > maxFeeSats) throw new IllegalArgumentException("Actual fee exceeds the reviewed limit");

        byte[] keyCopy = scalar.clone();
        PrivateKey key;
        try {
            key = new PrivateKey(keyCopy);
        } finally {
            Arrays.fill(keyCopy, (byte) 0);
        }
        if (!key.isValid()) throw new IllegalArgumentException("Invalid Bitcoin signing-key scalar");
        XonlyPublicKey internal = key.xOnlyPublicKey();
        Crypto.TaprootTweak tweak = Crypto.TaprootTweak.KeyPathTweak.INSTANCE;
        XonlyPublicKey outputKey = internal.outputKey(tweak).getFirst();
        byte[] expectedProgram = Script.write(Script.pay2tr(internal, tweak));
        List<TxOut> allPrevouts = new ArrayList<>(approved.size());
        for (int index = 0; index < approved.size(); index++) {
            TrustedPrevout prevout = approved.get(index);
            Input in = psbt.inputs.get(index);
            TxOut witness = in.getWitnessUtxo();
            if (!tx.txIn.get(index).outPoint.txid.equals(new TxId(prevout.txid))
                    || tx.txIn.get(index).outPoint.index != prevout.vout || witness == null
                    || witness.amount.toLong() != prevout.value
                    || !internal.equals(in.getTaprootInternalKey())
                    || !Arrays.equals(expectedProgram, witness.publicKeyScript.toByteArray())
                    || (prevout.script != null && !Arrays.equals(expectedProgram, prevout.script))) {
                throw new IllegalArgumentException("PSBT input " + index + " does not match its trusted BIP86 prevout");
            }
            allPrevouts.add(witness);
        }
        List<TxOut> signedContext = Collections.unmodifiableList(allPrevouts);
        Psbt finalized = psbt;
        for (int index = 0; index < signedContext.size(); index++) {
            byte[] auxiliaryRandom = new byte[32];
            ByteVector sig;
            try {
                RANDOM.nextBytes(auxiliaryRandom);
                sig = tx.signInputTaprootKeyPath(key, index, signedContext, SigHash.SIGHASH_DEFAULT,
                        null, null, new ByteVector32(auxiliaryRandom));
            } finally {
                Arrays.fill(auxiliaryRandom, (byte) 0);
            }
            if (sig.size() != 64 || !Crypto.verifySignatureSchnorr(
                    tx.hashForSigningTaprootKeyPath(index, signedContext, SigHash.SIGHASH_DEFAULT, null), sig, outputKey)) {
                throw new IllegalStateException("Provider returned an invalid BIP86 witness at input " + index);
            }
            finalized = right(finalized.finalizeWitnessInput(index,
                    new ScriptWitness(Collections.singletonList(sig))), "PSBT input finalization failed");
        }
        Transaction extracted = right(finalized.extract(), "Provider failed to verify and extract the signed spend");
        if (!extracted.getTxid().equals(tx.getTxid())) {
            throw new IllegalStateException("Finalized Bitcoin transaction differs from the reviewed transaction");
        }
        for (int index = 0; index < signedContext.size(); index++) {
            List<ByteVector> stack = extracted.txIn.get(index).witness.stack;
            if (stack.size() != 1 || stack.get(0).size() != 64
                    || !Crypto.verifySignatureSchnorr(tx.hashForSigningTaprootKeyPath(index, signedContext,
                            SigHash.SIGHASH_DEFAULT, null), stack.get(0), outputKey)) {
                throw new IllegalStateException("Provider returned an invalid finalized witness at input " + index);
            }
        }
        return new SignedSpend(Transaction.write(extracted), extracted.getTxid().toString(), actualFee);
    }

    /** Immutable independently observed UTXO; caller must verify network and current spendability. */
    public static final class TrustedPrevout {
        private final String txid;
        private final long vout;
        private final long value;
        private final byte[] script;

        public TrustedPrevout(String txid, long vout, long valueSats, byte[] p2trScript) {
            this(txid, vout, valueSats, p2trScript, false);
        }

        private TrustedPrevout(String txid, long vout, long value, byte[] script, boolean legacy) {
            if (txid == null || !txid.matches("[a-fA-F0-9]{64}") || vout < 0 || vout >= 0xffff_ffffL
                    || value <= 0 || value > MAX_MONEY
                    || (!legacy && (script == null || script.length != 34 || !Script.isPay2tr(script)))) {
                throw new IllegalArgumentException("Invalid independently trusted P2TR prevout");
            }
            this.txid = txid.toLowerCase(Locale.ROOT);
            this.vout = vout;
            this.value = value;
            this.script = script == null ? null : script.clone();
        }
    }

    public static final class SignedSpend {
        private final byte[] rawTransaction;
        private final String transactionId;
        private final long feeSats;

        private SignedSpend(byte[] rawTransaction, String transactionId, long feeSats) {
            this.rawTransaction = rawTransaction;
            this.transactionId = transactionId;
            this.feeSats = feeSats;
        }

        public byte[] rawTransaction() { return rawTransaction.clone(); }
        public String transactionId() { return transactionId; }
        public long feeSats() { return feeSats; }
    }

    private static int checkUnsignedShape(byte[] transaction, int numInputs) {
        Cursor c = new Cursor(transaction);
        c.skip(4);
        if (c.u8() != numInputs) throw new IllegalArgumentException("Unexpected number of reviewed inputs");
        for (int i = 0; i < numInputs; i++) {
            c.skip(36);
            if (c.u8() != 0) throw new IllegalArgumentException("Unsigned input must have no scriptSig");
            c.skip(4);
        }
        int outputs = c.u8();
        if (outputs < 1 || outputs > 2) throw new IllegalArgumentException("Expected one or two outputs");
        for (int i = 0; i < outputs; i++) {
            c.skip(8);
            int scriptLength = c.u8();
            if (scriptLength != 22 && scriptLength != 34) throw new IllegalArgumentException("Unsupported output script length");
            c.skip(scriptLength);
        }
        c.skip(4);
        c.finish();
        return outputs;
    }

    private static void checkMaps(byte[] bytes, byte[] reviewed, int numInputs, int numOutputs) {
        Cursor c = new Cursor(bytes);
        c.expect(MAGIC);
        boolean unsigned = false;
        boolean version = false;
        while (c.singleByteKey()) {
            int type = c.u8();
            int length = c.localLength();
            if (type == 0x00 && !unsigned && length == reviewed.length) {
                c.expect(reviewed);
                unsigned = true;
            } else if (type == 0xfb && !version && length == 4) {
                c.expect(new byte[4]);
                version = true;
            } else {
                throw new IllegalArgumentException("Unsupported or duplicate PSBT global field");
            }
        }
        if (!unsigned) throw new IllegalArgumentException("Missing reviewed unsigned transaction");
        for (int i = 0; i < numInputs; i++) checkInput(c);
        for (int i = 0; i < numOutputs; i++) {
            if (c.u8() != 0) throw new IllegalArgumentException("Output metadata is not supported");
        }
        c.finish();
    }

    private static void checkInput(Cursor c) {
        boolean prev = false;
        boolean internal = false;
        boolean sighash = false;
        while (c.singleByteKey()) {
            int type = c.u8();
            int length = c.localLength();
            if (type == 0x01 && !prev && length == 43) {
                // txout: 8 bytes amount, 1 byte compact-size, 34-byte P2TR scriptPubKey.
                c.skip(8);
                c.expect(new byte[]{34, 0x51, 32});
                c.skip(32);
                prev = true;
            } else if (type == 0x17 && !internal && length == 32) {
                c.skip(32);
                internal = true;
            } else if (type == 0x03 && !sighash && length == 4) {
                c.expect(new byte[4]);
                sighash = true;
            } else {
                throw new IllegalArgumentException("Unsupported or duplicate PSBT input field");
            }
        }
        if (!prev || !internal) {
            throw new IllegalArgumentException("Missing witness prevout or BIP86 internal key");
        }
    }

    @SuppressWarnings("unchecked")
    private static <L, R> R right(Either<L, R> either, String error) {
        if (!(either instanceof Either.Right)) {
            throw new IllegalArgumentException(error);
        }
        return ((Either.Right<R>) either).getValue();
    }

    private static final class Cursor {
        final byte[] bytes;
        int pos;
        Cursor(byte[] bytes) { this.bytes = bytes; }
        int u8() { if (pos >= bytes.length) throw new IllegalArgumentException("Truncated input"); return bytes[pos++] & 255; }
        void skip(int len) { if (len < 0 || len > bytes.length - pos) throw new IllegalArgumentException("Truncated input"); pos += len; }
        void expect(byte[] expected) { for (byte b : expected) if (u8() != (b & 255)) throw new IllegalArgumentException("PSBT bytes differ from the reviewed format"); }
        int localLength() {
            int prefix = u8();
            if (prefix < 253) return prefix;
            if (prefix == 253) {
                int n = u8() | (u8() << 8);
                if (n >= 253 && n <= MAX_UNSIGNED_BYTES) return n;
            }
            throw new IllegalArgumentException("Unsupported or noncanonical PSBT field length");
        }
        boolean singleByteKey() { int n = u8(); if (n > 1) throw new IllegalArgumentException("Unsupported PSBT key shape"); return n == 1; }
        void finish() { if (pos != bytes.length) throw new IllegalArgumentException("Unexpected trailing data"); }
    }
}
