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
import org.bitcoinj.core.Sha256Hash;
import org.bitcoinj.core.Utils;
import org.bitcoinj.core.VarInt;
import org.consenlabs.tokencore.foundation.crypto.BitcoinSecp256k1Key;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.BitcoinCashAddress;
import org.consenlabs.tokencore.wallet.address.BitcoinCashAddress.Network;
import org.consenlabs.tokencore.wallet.address.BitcoinCashAddress.Type;

/**
 * Reviewed, native BCH-only, same-key compressed P2PKH inputs.
 * SIGHASH_ALL | FORKID | UTXOS (0x61) binds all actual previous outputs, including
 * the absence of any native token prefix. No BTC legacy sighash, script spending, or RPC.
 */
public final class BitcoinCashPayment {
    private static final int VERSION = 2;
    private static final int SIGNING_TYPE = 0x61;
    private static final long FINAL_SEQUENCE = 0xffff_ffffL;
    private static final long MAX_SAT = 2_100_000_000_000_000L;
    // Conservative application output floor, not a promise of any network's current relay policy.
    private static final long MIN_OUTPUT_SAT = 600;
    private final Network network;
    private final BitcoinCashAddress sender;
    private final BitcoinCashAddress recipient;
    private final List<Input> inputs;
    private final long amount, fee, change;

    /**
     * Caller verifies every source output's unspent status, exact value, complete locking bytecode
     * and absence of token metadata on the intended chain. All remaining BCH goes to same sender;
     * no implicit dust burn, fees or change selection. Verify real relay policy independently.
     */
    public BitcoinCashPayment(Network network, List<Input> inputs, String senderAddress,
            String recipientAddress, long amountSatoshis, long feeSatoshis) {
        this.network = Objects.requireNonNull(network, "network");
        sender = BitcoinCashAddress.decode(network, senderAddress);
        recipient = BitcoinCashAddress.decode(network, recipientAddress);
        if (sender.getType() != Type.P2PKH || inputs == null || inputs.isEmpty() || inputs.size() > 100 ||
                amountSatoshis < MIN_OUTPUT_SAT || amountSatoshis > MAX_SAT || feeSatoshis <= 0 || feeSatoshis > MAX_SAT) {
            throw new IllegalArgumentException("Unsupported BCH sender, input count, amount or fee");
        }
        this.amount = amountSatoshis;
        this.fee = feeSatoshis;
        byte[] expected = sender.lockingBytecode();
        Set<String> refs = new HashSet<>();
        List<Input> reviewed = new ArrayList<>();
        long total = 0;
        for (Input i : inputs) {
            Objects.requireNonNull(i, "input");
            if (!MessageDigest.isEqual(i.script, expected) || !refs.add(i.txid + ":" + i.index)) {
                throw new IllegalArgumentException("Incorrect BCH previous output script or duplicate input");
            }
            total = Math.addExact(total, i.satoshis);
            if (total > MAX_SAT) throw new IllegalArgumentException("BCH total input value exceeds supply bound");
            reviewed.add(i);
        }
        change = total - amount - fee;
        if (change < 0 || (change > 0 && change < MIN_OUTPUT_SAT)) {
            throw new IllegalArgumentException("Insufficient BCH funds or dust change; do not implicitly burn it as fee");
        }
        this.inputs = java.util.Collections.unmodifiableList(reviewed);
    }

    public long getFeeSatoshis() { return fee; }
    public long getChangeSatoshis() { return change; }

    public TxSignResult sign(Network expectedNetwork, byte[] privateKey) {
        if (network != expectedNetwork) throw new IllegalArgumentException("BCH intended network mismatch");
        BitcoinSecp256k1Key key = new BitcoinSecp256k1Key(privateKey);
        if (!MessageDigest.isEqual(sender.lockingBytecode(), BitcoinCashAddress.fromPrivateKey(network, privateKey).lockingBytecode())) {
            throw new IllegalArgumentException("BCH signing key does not match reviewed sender");
        }
        byte[] pub = key.compressedPublicKey();
        try {
            ByteArrayOutputStream prevouts = new ByteArrayOutputStream(), utxos = new ByteArrayOutputStream(),
                    sequences = new ByteArrayOutputStream(), outputs = new ByteArrayOutputStream();
            for (Input i : inputs) {
                outpoint(prevouts, i);
                // SIGHASH_UTXOS commits all source outputs, in the same order with no count,
                // including the complete source script. Token prefixes are unsupported here.
                writeOutput(utxos, i.satoshis, i.script);
                le32(sequences, FINAL_SEQUENCE);
            }
            writeOutput(outputs, amount, recipient.lockingBytecode());
            if (change != 0) writeOutput(outputs, change, sender.lockingBytecode());
            byte[] hp = doubleHash(prevouts), hu = doubleHash(utxos), hs = doubleHash(sequences), ho = doubleHash(outputs);
            ByteArrayOutputStream raw = new ByteArrayOutputStream();
            le32(raw, VERSION);
            raw.write(new VarInt(inputs.size()).encode());
            for (Input input : inputs) {
                ByteArrayOutputStream p = new ByteArrayOutputStream();
                le32(p, VERSION);
                p.write(hp); p.write(hu); p.write(hs);
                outpoint(p, input);
                writeBytes(p, input.script);
                le64(p, input.satoshis);
                le32(p, FINAL_SEQUENCE);
                p.write(ho);
                le32(p, 0); // locktime
                le32(p, SIGNING_TYPE); // zero forkID, all outputs, all UTXOs
                byte[] signature = key.signBitcoinDigest(doubleHash(p));

                ByteArrayOutputStream scriptSig = new ByteArrayOutputStream();
                scriptSig.write(signature.length + 1); // canonical small push
                scriptSig.write(signature);
                scriptSig.write(SIGNING_TYPE);
                scriptSig.write(pub.length);
                scriptSig.write(pub);

                outpoint(raw, input);
                writeBytes(raw, scriptSig.toByteArray());
                le32(raw, FINAL_SEQUENCE);
            }
            raw.write(new VarInt(change == 0 ? 1 : 2).encode());
            raw.write(outputs.toByteArray());
            le32(raw, 0);
            byte[] tx = raw.toByteArray();
            return new TxSignResult(NumericUtil.bytesToHex(tx),
                    Sha256Hash.wrapReversed(Sha256Hash.hashTwice(tx)).toString());
        } catch (IOException e) {
            throw new IllegalStateException("BCH offline serialization failed", e);
        }
    }

    private static void outpoint(ByteArrayOutputStream to, Input input) throws IOException {
        to.write(NumericUtil.reverseBytes(NumericUtil.hexToBytes(input.txid)));
        le32(to, input.index);
    }

    private static void writeOutput(ByteArrayOutputStream to, long value, byte[] script) throws IOException {
        le64(to, value); writeBytes(to, script);
    }
    private static void writeBytes(ByteArrayOutputStream to, byte[] bytes) throws IOException {
        to.write(new VarInt(bytes.length).encode()); to.write(bytes);
    }
    private static void le32(ByteArrayOutputStream to, long n) throws IOException { Utils.uint32ToByteStreamLE(n, to); }
    private static void le64(ByteArrayOutputStream to, long n) throws IOException { Utils.uint64ToByteStreamLE(BigInteger.valueOf(n), to); }
    private static byte[] doubleHash(ByteArrayOutputStream bytes) { return Sha256Hash.hashTwice(bytes.toByteArray()); }

    public static final class Input {
        private final String txid;
        private final long index, satoshis;
        private final byte[] script;

        /**
         * Exact previous BCH output declared token-free, not a script guess derived from address.
         * Require plain P2PKH locking bytecode. A token prefix, redeem script or witness program
         * is not accepted. Incorrect/missing real prevout data invalidates the 0x61 signature.
         */
        public Input(String txid, long outputIndex, long satoshis, String completeLockingBytecodeHex) {
            if (txid == null || !txid.matches("[0-9a-fA-F]{64}") || outputIndex < 0 ||
                    outputIndex >= 0xffff_ffffL || satoshis <= 0 || satoshis > MAX_SAT ||
                    completeLockingBytecodeHex == null || !completeLockingBytecodeHex.matches("(?i)76a914[0-9a-f]{40}88ac")) {
                throw new IllegalArgumentException("Invalid or unsupported BCH token-free P2PKH source output");
            }
            this.txid = txid.toLowerCase(Locale.ROOT);
            this.index = outputIndex;
            this.satoshis = satoshis;
            this.script = NumericUtil.hexToBytes(completeLockingBytecodeHex);
        }
    }
}
