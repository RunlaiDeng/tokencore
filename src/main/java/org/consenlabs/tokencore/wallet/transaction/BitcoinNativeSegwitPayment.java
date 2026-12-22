package org.consenlabs.tokencore.wallet.transaction;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import org.bitcoinj.core.Coin;
import org.bitcoinj.core.Sha256Hash;
import org.bitcoinj.core.Transaction;
import org.bitcoinj.core.TransactionInput;
import org.bitcoinj.core.TransactionOutput;
import org.bitcoinj.core.Utils;
import org.bitcoinj.core.VarInt;
import org.bitcoinj.script.Script;
import org.consenlabs.tokencore.foundation.crypto.BitcoinSecp256k1Key;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.BitcoinNativeSegwitAddressCreator;
import org.consenlabs.tokencore.wallet.address.BitcoinNativeSegwitAddressCreator.Network;

/** BIP143 SIGHASH_ALL for native Bitcoin P2WPKH. Explicit UTXOs; no node, PSBT input or broadcast. */
public final class BitcoinNativeSegwitPayment {
    private static final int VERSION = 2;
    private static final long LOCKTIME = 0L;
    private static final long FINAL_SEQUENCE = 0xffff_ffffL;
    private static final byte SIGHASH_ALL = 1;
    private static final long MAX_SAT = 2_100_000_000_000_000L;
    private static final long MIN_OUTPUT_SAT = 294;
    private final Network network;
    private final List<Input> inputs;
    private final byte[] senderHash;
    private final byte[] recipientHash;
    private final long satoshis;
    private final long fee;
    private final long change;

    /**
     * Supply only reviewed UTXOs for the stated sender, the native P2WPKH recipient, and an
     * explicit amount and fee. Change returns to that sender. The default output floor is
     * 294 sats; confirm current transaction policy and the actual UTXOs independently.
     */
    public BitcoinNativeSegwitPayment(Network network, List<Input> inputs, String sender, String recipient,
            long satoshis, long fee) {
        this.network = Objects.requireNonNull(network, "network");
        BitcoinNativeSegwitAddressCreator codec = new BitcoinNativeSegwitAddressCreator(network);
        senderHash = codec.decodeAddress(sender);
        recipientHash = codec.decodeAddress(recipient);
        if (satoshis < MIN_OUTPUT_SAT || satoshis > MAX_SAT || fee <= 0 || fee > MAX_SAT
                || inputs == null || inputs.isEmpty() || inputs.size() > 100) {
            throw new IllegalArgumentException("Invalid Bitcoin amount, fee, or number of inputs");
        }
        this.satoshis = satoshis;
        this.fee = fee;
        this.inputs = new ArrayList<>(inputs.size());
        long total = 0;
        Set<String> seen = new HashSet<>();
        byte[] expectedScript = witnessScript(senderHash);
        for (Input input : inputs) {
            Objects.requireNonNull(input, "input");
            if (!MessageDigest.isEqual(expectedScript, input.script)) {
                throw new IllegalArgumentException("Bitcoin input does not belong to the sender script");
            }
            if (!seen.add(input.txid + ":" + input.vout)) throw new IllegalArgumentException("Duplicate Bitcoin input");
            total += input.satoshis;
            if (total > MAX_SAT) throw new IllegalArgumentException("Bitcoin input amount exceeds monetary range");
            this.inputs.add(input);
        }
        change = total - satoshis - fee;
        if (change < 0 || (change > 0 && change < MIN_OUTPUT_SAT)) {
            throw new IllegalArgumentException("Bitcoin inputs cannot cover the explicit fee/amount or leave dust change");
        }
    }

    public long getFeeSatoshis() { return fee; }

    public TxSignResult sign(Network expectedNetwork, byte[] privateKey) {
        if (network != expectedNetwork) throw new IllegalArgumentException("Bitcoin network mismatch");
        BitcoinSecp256k1Key key = new BitcoinSecp256k1Key(privateKey);
        byte[] publicKey = key.compressedPublicKey();
        if (!MessageDigest.isEqual(senderHash, Utils.sha256hash160(publicKey))) {
            throw new IllegalArgumentException("Bitcoin key does not match the sender witness program");
        }
        Transaction base = new Transaction(network.parameters());
        base.setVersion(VERSION);
        base.setLockTime(LOCKTIME);
        for (Input in : inputs) {
            TransactionInput entry = base.addInput(Sha256Hash.wrap(in.txid), in.vout, new Script(new byte[0]));
            entry.setSequenceNumber(FINAL_SEQUENCE);
        }
        base.addOutput(Coin.valueOf(satoshis), new Script(witnessScript(recipientHash)));
        if (change > 0) base.addOutput(Coin.valueOf(change), new Script(witnessScript(senderHash)));
        try {
            ByteArrayOutputStream prevouts = new ByteArrayOutputStream();
            ByteArrayOutputStream sequences = new ByteArrayOutputStream();
            for (TransactionInput entry : base.getInputs()) {
                entry.getOutpoint().bitcoinSerialize(prevouts);
                Utils.uint32ToByteStreamLE(entry.getSequenceNumber(), sequences);
            }
            ByteArrayOutputStream outputs = new ByteArrayOutputStream();
            for (TransactionOutput output : base.getOutputs()) output.bitcoinSerialize(outputs);
            byte[] hashPrevouts = Sha256Hash.hashTwice(prevouts.toByteArray());
            byte[] hashSequences = Sha256Hash.hashTwice(sequences.toByteArray());
            byte[] hashOutputs = Sha256Hash.hashTwice(outputs.toByteArray());

            byte[] scriptCode = new byte[26];
            System.arraycopy(new byte[] {25, 0x76, (byte)0xa9, 20}, 0, scriptCode, 0, 4);
            System.arraycopy(senderHash, 0, scriptCode, 4, 20);
            scriptCode[24] = (byte)0x88;
            scriptCode[25] = (byte)0xac;

            byte[] stripped = base.bitcoinSerialize();
            ByteArrayOutputStream raw = new ByteArrayOutputStream();
            raw.write(stripped, 0, 4);
            raw.write(0);
            raw.write(1);
            raw.write(stripped, 4, stripped.length - 8);
            for (int i = 0; i < inputs.size(); i++) {
                ByteArrayOutputStream preimage = new ByteArrayOutputStream();
                Utils.uint32ToByteStreamLE(VERSION, preimage);
                preimage.write(hashPrevouts);
                preimage.write(hashSequences);
                base.getInput(i).getOutpoint().bitcoinSerialize(preimage);
                preimage.write(scriptCode);
                Utils.uint64ToByteStreamLE(BigInteger.valueOf(inputs.get(i).satoshis), preimage);
                Utils.uint32ToByteStreamLE(FINAL_SEQUENCE, preimage);
                preimage.write(hashOutputs);
                Utils.uint32ToByteStreamLE(LOCKTIME, preimage);
                Utils.uint32ToByteStreamLE(SIGHASH_ALL, preimage);
                byte[] digest = Sha256Hash.hashTwice(preimage.toByteArray());
                byte[] signature = key.signBitcoinDigest(digest);
                raw.write(2); // two witness items: DER signature + hash flag, compressed public key
                raw.write(new VarInt(signature.length + 1).encode());
                raw.write(signature);
                raw.write(SIGHASH_ALL);
                raw.write(new VarInt(publicKey.length).encode());
                raw.write(publicKey);
            }
            raw.write(stripped, stripped.length - 4, 4);
            byte[] serialized = raw.toByteArray();
            return new TxSignResult(NumericUtil.bytesToHex(serialized), id(stripped), id(serialized));
        } catch (IOException unexpected) {
            throw new IllegalStateException("Bitcoin offline serialization failed", unexpected);
        }
    }

    private static String id(byte[] payload) {
        return Sha256Hash.wrapReversed(Sha256Hash.hashTwice(payload)).toString();
    }

    private static byte[] witnessScript(byte[] hash) {
        byte[] script = new byte[22];
        script[1] = 20;
        System.arraycopy(hash, 0, script, 2, 20);
        return script;
    }

    public static final class Input {
        private final String txid;
        private final long vout;
        private final long satoshis;
        private final byte[] script;

        /** scriptPubKey is from the independently verified previous output, not a redeem script. */
        public Input(String txid, long vout, long satoshis, String scriptPubKey) {
            if (txid == null || !txid.matches("[a-fA-F0-9]{64}") || vout < 0 || vout >= 0xffff_ffffL
                    || satoshis <= 0 || satoshis > MAX_SAT
                    || scriptPubKey == null || !scriptPubKey.matches("0014[a-fA-F0-9]{40}")) {
                throw new IllegalArgumentException("Invalid Bitcoin native P2WPKH previous output");
            }
            this.txid = txid.toLowerCase(Locale.ROOT);
            this.vout = vout;
            this.satoshis = satoshis;
            this.script = NumericUtil.hexToBytes(scriptPubKey);
        }
    }
}
