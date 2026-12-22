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
import java.util.Arrays;
import java.util.Collections;

/**
 * Offline signer for an independently reviewed, one-input BIP86 key-path
 * PSBTv0. Other PSBT formats, sighashes and script paths are deliberately rejected.
 */
public final class BitcoinTaprootPsbt {
    private static final byte[] MAGIC = new byte[]{0x70, 0x73, 0x62, 0x74, (byte) 0xff};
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
        if (psbtBytes == null || psbtBytes.length > 4096 || unsignedReviewed == null
                || unsignedReviewed.length > 200 || trustedTxid == null || !trustedTxid.matches("[a-fA-F0-9]{64}")
                || trustedVout < 0 || trustedVout >= 0xffff_ffffL || trustedSats <= 0 || trustedSats > MAX_MONEY
                || maxFeeSats < 0 || maxFeeSats > trustedSats || scalar == null || scalar.length != 32) {
            throw new IllegalArgumentException("Invalid reviewed Bitcoin transaction bounds");
        }
        // Reject layouts beyond this narrow proof before invoking an external parser.
        // No allocation is driven by untrusted CompactSize values.
        byte[] reviewed = unsignedReviewed.clone();
        byte[] psbtInput = psbtBytes.clone();
        int outputCount = checkUnsignedShape(reviewed);
        checkMaps(psbtInput, reviewed, outputCount);
        Psbt psbt;
        try {
            psbt = right(Psbt.read(psbtInput), "Invalid PSBT");
        } catch (RuntimeException ex) {
            throw new IllegalArgumentException("Invalid PSBT");
        }
        Transaction tx = psbt.global.tx;
        Input in = psbt.inputs.get(0);
        TxOut prev = in.getWitnessUtxo();
        if (psbt.global.version != 0 || (tx.version != 1 && tx.version != 2)
                || !Arrays.equals(reviewed, Transaction.write(tx))
                || tx.txIn.size() != 1 || tx.txOut.isEmpty() || tx.txOut.size() > 2
                || !tx.txIn.get(0).outPoint.txid.equals(new TxId(trustedTxid))
                || tx.txIn.get(0).outPoint.index != trustedVout
                || prev == null || prev.amount.toLong() != trustedSats) {
            throw new IllegalArgumentException("PSBT does not match the reviewed transaction or trusted prevout");
        }
        long total = 0;
        for (TxOut out : tx.txOut) {
            long amount = out.amount.toLong();
            if (!Script.isPay2tr(out.publicKeyScript.toByteArray())
                    && !Script.isPay2wpkh(out.publicKeyScript.toByteArray())) {
                throw new IllegalArgumentException("Only explicit P2TR and P2WPKH destinations are supported");
            }
            if (amount <= 0 || amount > MAX_MONEY || amount > trustedSats - total) {
                throw new IllegalArgumentException("Output amount exceeds the trusted input");
            }
            total += amount;
        }
        if (trustedSats - total > maxFeeSats) {
            throw new IllegalArgumentException("Actual fee exceeds the reviewed limit");
        }
        byte[] keyCopy = scalar.clone();
        PrivateKey key;
        try {
            key = new PrivateKey(keyCopy);
        } finally {
            Arrays.fill(keyCopy, (byte) 0);
        }
        if (!key.isValid()) {
            throw new IllegalArgumentException("Invalid Bitcoin signing-key scalar");
        }
        XonlyPublicKey internal = key.xOnlyPublicKey();
        Crypto.TaprootTweak tweak = Crypto.TaprootTweak.KeyPathTweak.INSTANCE;
        byte[] expectedProgram = Script.write(Script.pay2tr(internal, tweak));
        if (!internal.equals(in.getTaprootInternalKey()) || !Arrays.equals(expectedProgram, prev.publicKeyScript.toByteArray())) {
            throw new IllegalArgumentException("Signing key does not own the exact BIP86 prevout");
        }
        byte[] auxiliaryRandom = new byte[32];
        ByteVector sig;
        try {
            RANDOM.nextBytes(auxiliaryRandom);
            sig = tx.signInputTaprootKeyPath(key, 0, Collections.singletonList(prev),
                    SigHash.SIGHASH_DEFAULT, null, null, new ByteVector32(auxiliaryRandom));
        } finally {
            Arrays.fill(auxiliaryRandom, (byte) 0);
        }
        if (sig.size() != 64 || !Crypto.verifySignatureSchnorr(
                tx.hashForSigningTaprootKeyPath(0, Collections.singletonList(prev), SigHash.SIGHASH_DEFAULT, null),
                sig, internal.outputKey(tweak).getFirst())) {
            throw new IllegalStateException("Provider returned an invalid key-path signature");
        }
        Psbt finalized = right(psbt.finalizeWitnessInput(0,
                new ScriptWitness(Collections.singletonList(sig))), "PSBT finalization failed");
        Transaction extracted = right(finalized.extract(), "Provider failed to verify and extract the signed spend");
        return new SignedSpend(Transaction.write(extracted), extracted.getTxid().toString(), trustedSats - total);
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

    private static int checkUnsignedShape(byte[] transaction) {
        Cursor c = new Cursor(transaction);
        c.skip(4);
        if (c.u8() != 1) throw new IllegalArgumentException("Expected one input");
        c.skip(36);
        if (c.u8() != 0) throw new IllegalArgumentException("Unsigned input must have no scriptSig");
        c.skip(4);
        int outputs = c.u8();
        if (outputs < 1 || outputs > 2) throw new IllegalArgumentException("Expected one or two outputs");
        for (int i = 0; i < outputs; i++) {
            c.skip(8);
            int scriptLength = c.u8();
            if (scriptLength == 0 || scriptLength > 65) throw new IllegalArgumentException("Unsupported output script length");
            c.skip(scriptLength);
        }
        c.skip(4);
        c.finish();
        return outputs;
    }

    private static void checkMaps(byte[] bytes, byte[] reviewed, int numOutputs) {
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
        if (!unsigned || !prev || !internal) {
            throw new IllegalArgumentException("Missing unsigned transaction, witness prevout or BIP86 internal key");
        }
        for (int i = 0; i < numOutputs; i++) {
            if (c.u8() != 0) throw new IllegalArgumentException("Output metadata is not supported");
        }
        c.finish();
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
        int localLength() { int n = u8(); if (n >= 253) throw new IllegalArgumentException("Unsupported PSBT field length"); return n; }
        boolean singleByteKey() { int n = u8(); if (n > 1) throw new IllegalArgumentException("Unsupported PSBT key shape"); return n == 1; }
        void finish() { if (pos != bytes.length) throw new IllegalArgumentException("Unexpected trailing data"); }
    }
}
