package io.github.runlaideng.tokencore.cardano;

import co.nstant.in.cbor.CborException;
import com.bloxbean.cardano.client.address.Address;
import com.bloxbean.cardano.client.common.cbor.CborSerializationUtil;
import com.bloxbean.cardano.client.exception.AddressExcepion;
import com.bloxbean.cardano.client.exception.CborSerializationException;
import com.bloxbean.cardano.client.spec.NetworkId;
import com.bloxbean.cardano.client.transaction.spec.MultiAsset;
import com.bloxbean.cardano.client.transaction.spec.TransactionBody;
import com.bloxbean.cardano.client.transaction.spec.TransactionInput;
import com.bloxbean.cardano.client.transaction.spec.TransactionOutput;
import com.bloxbean.cardano.client.transaction.spec.Value;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;

import static io.github.runlaideng.tokencore.cardano.CardanoAdaPayment.Network;

/**
 * Offline Conway native-asset payment with one reviewed spending credential and one recipient.
 * No minting, scripts, token discovery, coin selection, or network requests.
 */
public final class CardanoAssetPayment {
    private static final int MAX_INPUTS = 128;
    private static final int MAX_ASSETS = 64;
    private static final int UTXO_ENTRY_OVERHEAD = 160;
    private static final BigInteger MAX_ASSET_QUANTITY = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    private static final Pattern POLICY = Pattern.compile("[0-9a-fA-F]{56}");
    private static final Pattern ASSET_NAME = Pattern.compile("(?:[0-9a-fA-F]{2}){0,32}");
    private static final Pattern TX_HASH = Pattern.compile("[0-9a-fA-F]{64}");

    private final Network network;
    private final List<Input> inputs;
    private final String sender, recipient;
    private final Amount payment, change;
    private final long fee, expirySlot;
    private final ProtocolParameters parameters;

    /**
     * Builds exactly one transfer. Every input must have its entire authentic value (including
     * all native assets), with no datum or reference script, and one key-backed payment credential.
     * All remaining ADA and assets are returned to the reviewed sender address. The caller must
     * verify provenance, unspent status, current slot and current network parameters; amounts
     * are integral raw units. Compilation of a valid wire format does not prove ledger acceptance.
     */
    public CardanoAssetPayment(Network network, List<Input> inputs, String sender, String recipient,
            Amount payment, long feeLovelace, long expirySlot, ProtocolParameters parameters) {
        this.network = Objects.requireNonNull(network, "network");
        this.parameters = Objects.requireNonNull(parameters, "parameters");
        Address source = CardanoAdaPayment.parseKeyAddress(network, sender);
        this.sender = source.toBech32();
        this.recipient = CardanoAdaPayment.parseKeyAddress(network, recipient).toBech32();
        this.payment = Objects.requireNonNull(payment, "payment");
        if (payment.assets.isEmpty()) throw new IllegalArgumentException("A nonempty native-asset payment is required");
        fee = CardanoAdaPayment.lovelace(feeLovelace, "fee");
        if (expirySlot <= 0 || inputs == null || inputs.isEmpty() || inputs.size() > MAX_INPUTS) {
            throw new IllegalArgumentException("Invalid Cardano expiry slot or input count");
        }
        this.expirySlot = expirySlot;

        Set<String> references = new HashSet<>();
        List<Input> reviewed = new ArrayList<>();
        Map<AssetId, BigInteger> totals = new TreeMap<>();
        long subtotal = 0;
        for (Input input : inputs) {
            Objects.requireNonNull(input, "input");
            Address previous = CardanoAdaPayment.parseKeyAddress(network, input.address);
            if (!MessageDigest.isEqual(CardanoAdaPayment.paymentKeyHash(source), CardanoAdaPayment.paymentKeyHash(previous))) {
                throw new IllegalArgumentException("Cardano input payment credential mismatch");
            }
            if (!references.add(input.transactionId + ":" + input.index)) {
                throw new IllegalArgumentException("Duplicate Cardano input");
            }
            subtotal = CardanoAdaPayment.lovelace(Math.addExact(subtotal, input.amount.lovelace), "input total");
            input.amount.assets.forEach((id, count) -> totals.merge(id, count, BigInteger::add));
            if (totals.size() > MAX_ASSETS) throw new IllegalArgumentException("Too many distinct input assets");
            reviewed.add(input);
        }
        if (subtotal < payment.lovelace + fee) throw new IllegalArgumentException("Insufficient Cardano ADA");
        for (Map.Entry<AssetId, BigInteger> debit : payment.assets.entrySet()) {
            BigInteger available = totals.getOrDefault(debit.getKey(), BigInteger.ZERO);
            if (available.compareTo(debit.getValue()) < 0) throw new IllegalArgumentException("Insufficient Cardano native asset");
            BigInteger remaining = available.subtract(debit.getValue());
            if (remaining.signum() == 0) totals.remove(debit.getKey()); else totals.put(debit.getKey(), remaining);
        }
        long remainingAda = subtotal - payment.lovelace - fee;
        if (remainingAda == 0 && !totals.isEmpty()) {
            throw new IllegalArgumentException("Native-asset change requires ADA");
        }
        this.change = remainingAda == 0 ? null : new Amount(remainingAda, totals);
        reviewed.sort(Comparator.comparing((Input i) -> i.transactionId).thenComparingInt(i -> i.index));
        this.inputs = List.copyOf(reviewed);

        checkedOutput(this.recipient, payment);
        if (change != null) checkedOutput(this.sender, change);
    }

    /** All reviewed remainder, or null when exact spend leaves no change. */
    public Amount getChange() { return change; }

    /** Signs the validated transfer; fee and size checks use the complete one-witness transaction. */
    public CardanoAdaPayment.Signed sign(Network expectedNetwork, byte[] seed) {
        var key = CardanoAdaPayment.requireSigner(network, expectedNetwork, sender, seed);
        List<TransactionInput> references = new ArrayList<>();
        for (Input i : inputs) references.add(new TransactionInput(i.transactionId, i.index));
        List<TransactionOutput> outputs = new ArrayList<>();
        outputs.add(checkedOutput(recipient, payment));
        if (change != null) outputs.add(checkedOutput(sender, change));
        TransactionBody body = TransactionBody.builder().inputs(references).outputs(outputs)
                .fee(BigInteger.valueOf(fee)).ttl(expirySlot)
                .networkId(network == Network.MAINNET ? NetworkId.MAINNET : NetworkId.TESTNET).build();
        CardanoAdaPayment.Signed signed = CardanoAdaPayment.signReviewedBody(body, key);
        long signedSize = signed.getCborHex().length() / 2L;
        if (signedSize > parameters.maxTransactionBytes) throw new IllegalArgumentException("Cardano transaction exceeds reviewed size limit");
        BigInteger minimumFee = BigInteger.valueOf(parameters.feePerByte)
                .multiply(BigInteger.valueOf(signedSize)).add(BigInteger.valueOf(parameters.fixedFee));
        if (BigInteger.valueOf(fee).compareTo(minimumFee) < 0) throw new IllegalArgumentException("Insufficient Cardano transaction fee");
        return signed;
    }

    private TransactionOutput checkedOutput(String address, Amount amount) {
        Map<String, List<com.bloxbean.cardano.client.transaction.spec.Asset>> policies = new TreeMap<>();
        for (Map.Entry<AssetId, BigInteger> entry : amount.assets.entrySet()) {
            AssetId id = entry.getKey();
            // SDK interprets non-prefixed names as text. Preserve raw bytes, even empty and non-UTF-8 names.
            policies.computeIfAbsent(id.policyId, ignored -> new ArrayList<>()).add(
                    new com.bloxbean.cardano.client.transaction.spec.Asset("0x" + id.assetNameHex, entry.getValue()));
        }
        List<MultiAsset> nativeAssets = new ArrayList<>();
        policies.forEach((policy, entries) -> nativeAssets.add(new MultiAsset(policy, entries)));
        Value value = nativeAssets.isEmpty() ? Value.fromCoin(BigInteger.valueOf(amount.lovelace))
                : new Value(BigInteger.valueOf(amount.lovelace), nativeAssets);
        TransactionOutput output = new TransactionOutput(address, value);
        try {
            int valueBytes = CborSerializationUtil.serialize(value.serialize()).length;
            if (valueBytes > parameters.maxValueBytes) throw new IllegalArgumentException("Cardano output value exceeds reviewed size limit");
            int outputBytes = CborSerializationUtil.serialize(output.serialize()).length;
            BigInteger minimumAda = BigInteger.valueOf(parameters.coinsPerUtxoByte)
                    .multiply(BigInteger.valueOf(UTXO_ENTRY_OVERHEAD + outputBytes));
            if (BigInteger.valueOf(amount.lovelace).compareTo(minimumAda) < 0) {
                throw new IllegalArgumentException("Insufficient ADA for Cardano recipient or change output");
            }
            return output;
        } catch (AddressExcepion | CborSerializationException | CborException e) {
            throw new IllegalStateException("Cardano output serialization failed", e);
        }
    }

    /**
     * All five values must come from authentic, current parameters of the chosen network.
     * No fallback or global network defaults. Size limits are in bytes.
     */
    public static final class ProtocolParameters {
        private final long coinsPerUtxoByte, feePerByte, fixedFee;
        private final int maxValueBytes, maxTransactionBytes;

        public ProtocolParameters(long coinsPerUtxoByte, long feePerByte, long fixedFee,
                int maxValueBytes, int maxTransactionBytes) {
            this.coinsPerUtxoByte = CardanoAdaPayment.lovelace(coinsPerUtxoByte, "coins per UTXO byte");
            this.feePerByte = CardanoAdaPayment.lovelace(feePerByte, "fee per byte");
            this.fixedFee = CardanoAdaPayment.lovelace(fixedFee, "fixed fee");
            if (maxValueBytes <= 0 || maxTransactionBytes <= 0 || maxValueBytes > maxTransactionBytes) {
                throw new IllegalArgumentException("Invalid Cardano size limits");
            }
            this.maxValueBytes = maxValueBytes;
            this.maxTransactionBytes = maxTransactionBytes;
        }
    }

    /** Native asset identity: hex policy ID (56 characters) and hex byte name (0 to 64 characters). */
    public static final class AssetId implements Comparable<AssetId> {
        private final String policyId, assetNameHex;

        public AssetId(String policyId, String assetNameHex) {
            if (policyId == null || !POLICY.matcher(policyId).matches() ||
                    assetNameHex == null || !ASSET_NAME.matcher(assetNameHex).matches()) {
                throw new IllegalArgumentException("Invalid Cardano policy ID or binary asset name");
            }
            this.policyId = policyId.toLowerCase(Locale.ROOT);
            this.assetNameHex = assetNameHex.toLowerCase(Locale.ROOT);
        }

        public String getPolicyId() { return policyId; }
        public String getAssetNameHex() { return assetNameHex; }
        @Override public int compareTo(AssetId other) {
            int c = policyId.compareTo(other.policyId);
            if (c != 0) return c;
            c = Integer.compare(assetNameHex.length(), other.assetNameHex.length());
            return c != 0 ? c : assetNameHex.compareTo(other.assetNameHex);
        }
        @Override public boolean equals(Object other) {
            return other instanceof AssetId && compareTo((AssetId) other) == 0;
        }
        @Override public int hashCode() { return Objects.hash(policyId, assetNameHex); }
    }

    /** Complete output value; ADA and positive integral raw asset units, no decimal conversion. */
    public static final class Amount {
        private final long lovelace;
        private final Map<AssetId, BigInteger> assets;

        public Amount(long lovelace, Map<AssetId, BigInteger> assets) {
            this.lovelace = CardanoAdaPayment.lovelace(lovelace, "output lovelace");
            if (assets == null || assets.size() > MAX_ASSETS) throw new IllegalArgumentException("Invalid Cardano asset count");
            Map<AssetId, BigInteger> copied = new TreeMap<>();
            for (Map.Entry<AssetId, BigInteger> e : assets.entrySet()) {
                AssetId id = Objects.requireNonNull(e.getKey(), "asset identity");
                BigInteger quantity = Objects.requireNonNull(e.getValue(), "asset quantity");
                if (quantity.signum() <= 0 || quantity.compareTo(MAX_ASSET_QUANTITY) > 0) {
                    throw new IllegalArgumentException("Invalid Cardano native asset quantity");
                }
                if (copied.put(id, quantity) != null) throw new IllegalArgumentException("Duplicate Cardano asset identity");
            }
            this.assets = Collections.unmodifiableMap(copied);
        }
        public long getLovelace() { return lovelace; }
        public Map<AssetId, BigInteger> getAssets() { return assets; }
    }

    /** An explicit reviewed outpoint, key-backed address and entire native value. */
    public static final class Input {
        private final String transactionId, address;
        private final int index;
        private final Amount amount;

        public Input(String transactionId, int outputIndex, String outputAddress, Amount entireValue) {
            if (transactionId == null || !TX_HASH.matcher(transactionId).matches() || outputIndex < 0 || outputIndex > 65535) {
                throw new IllegalArgumentException("Invalid Cardano input outpoint");
            }
            this.transactionId = transactionId.toLowerCase(Locale.ROOT);
            this.index = outputIndex;
            this.address = outputAddress;
            this.amount = Objects.requireNonNull(entireValue, "entire input value");
        }
    }
}
