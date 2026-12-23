package io.github.runlaideng.tokencore.cardano;

import co.nstant.in.cbor.CborException;
import com.bloxbean.cardano.client.address.Address;
import com.bloxbean.cardano.client.address.AddressProvider;
import com.bloxbean.cardano.client.address.AddressType;
import com.bloxbean.cardano.client.address.Credential;
import com.bloxbean.cardano.client.common.cbor.CborSerializationUtil;
import com.bloxbean.cardano.client.common.model.Networks;
import com.bloxbean.cardano.client.crypto.Blake2bUtil;
import com.bloxbean.cardano.client.exception.AddressExcepion;
import com.bloxbean.cardano.client.exception.CborSerializationException;
import com.bloxbean.cardano.client.spec.Era;
import com.bloxbean.cardano.client.spec.NetworkId;
import com.bloxbean.cardano.client.transaction.spec.Transaction;
import com.bloxbean.cardano.client.transaction.spec.TransactionBody;
import com.bloxbean.cardano.client.transaction.spec.TransactionInput;
import com.bloxbean.cardano.client.transaction.spec.TransactionOutput;
import com.bloxbean.cardano.client.transaction.spec.TransactionWitnessSet;
import com.bloxbean.cardano.client.transaction.spec.Value;
import com.bloxbean.cardano.client.transaction.spec.VkeyWitness;
import com.bloxbean.cardano.client.util.HexUtil;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/** Offline, single-witness Cardano Conway native ADA payment from caller-verified ADA-only UTXOs. */
public final class CardanoAdaPayment {
    private static final long MAX_LOVELACE = 45_000_000_000_000_000L;
    private static final Pattern INPUT_HASH = Pattern.compile("[a-fA-F0-9]{64}");
    private static final Pattern PAY_ADDRESS = Pattern.compile("addr(?:_test)?1[023456789acdefghjklmnpqrstuvwxyz]+");

    /** Testnet addresses share identifier zero; this does not distinguish preview from preprod. */
    public enum Network { MAINNET, TESTNET }

    private final Network network;
    private final List<Input> inputs;
    private final String sender;
    private final String recipient;
    private final long amount;
    private final long fee;
    private final long change;
    private final long expirySlot;

    /**
     * Inputs must be verified unspent, ADA-only and spendable by one payment credential.
     * Change always returns to the sender. The caller must verify each UTXO, slot, fee and minimum
     * output values using authentic current protocol parameters before approving the signer.
     */
    public CardanoAdaPayment(Network network, List<Input> inputs, String sender, String recipient,
            long amountLovelace, long feeLovelace, long expirySlot) {
        this.network = Objects.requireNonNull(network, "network");
        Address senderAddress = parseKeyAddress(network, sender);
        this.sender = senderAddress.toBech32();
        this.recipient = parseKeyAddress(network, recipient).toBech32();
        this.amount = lovelace(amountLovelace, "payment amount");
        this.fee = lovelace(feeLovelace, "fee");
        if (expirySlot <= 0 || inputs == null || inputs.isEmpty() || inputs.size() > 128) {
            throw new IllegalArgumentException("Invalid Cardano expiry slot or input count");
        }
        this.expirySlot = expirySlot;
        List<Input> reviewedInputs = new ArrayList<>(inputs.size());
        Set<String> distinct = new HashSet<>();
        long subtotal = 0;
        for (Input input : inputs) {
            Objects.requireNonNull(input, "input");
            Address previous = parseKeyAddress(network, input.outputAddress);
            if (!MessageDigest.isEqual(paymentKeyHash(senderAddress), paymentKeyHash(previous))) {
                throw new IllegalArgumentException("Cardano input payment credential mismatch");
            }
            if (!distinct.add(input.transactionId + ":" + input.outputIndex)) {
                throw new IllegalArgumentException("Duplicate Cardano input");
            }
            subtotal = lovelace(Math.addExact(subtotal, input.lovelace), "input total");
            reviewedInputs.add(input);
        }
        if (subtotal < amount + fee) {
            throw new IllegalArgumentException("Cardano insufficient input value");
        }
        change = subtotal - amount - fee;
        reviewedInputs.sort(Comparator.comparing((Input input) -> input.transactionId)
                .thenComparingInt(input -> input.outputIndex));
        this.inputs = List.copyOf(reviewedInputs);
    }

    /** Computes a key-backed enterprise address for a raw, normal 32-byte Ed25519 seed. */
    public static String enterpriseAddress(Network network, byte[] seed) {
        Objects.requireNonNull(network, "network");
        byte[] keyHash = Blake2bUtil.blake2bHash224(privateKey(seed).generatePublicKey().getEncoded());
        return AddressProvider.getEntAddress(Credential.fromKey(keyHash),
                network == Network.MAINNET ? Networks.mainnet() : Networks.testnet()).toBech32();
    }

    /** Signs exactly one reviewed ADA payment, not arbitrary CBOR or an unverified transaction. */
    public Signed sign(Network expectedNetwork, byte[] seed) {
        Ed25519PrivateKeyParameters key = requireSigner(network, expectedNetwork, sender, seed);
        List<TransactionInput> references = new ArrayList<>();
        for (Input input : inputs) {
            references.add(new TransactionInput(input.transactionId, input.outputIndex));
        }
        List<TransactionOutput> outputs = new ArrayList<>();
        outputs.add(new TransactionOutput(recipient, Value.fromCoin(BigInteger.valueOf(amount))));
        if (change > 0) {
            outputs.add(new TransactionOutput(sender, Value.fromCoin(BigInteger.valueOf(change))));
        }
        TransactionBody body = TransactionBody.builder().inputs(references).outputs(outputs)
                .fee(BigInteger.valueOf(fee)).ttl(expirySlot)
                .networkId(network == Network.MAINNET ? NetworkId.MAINNET : NetworkId.TESTNET)
                .build();
        return signReviewedBody(body, key);
    }

    static Ed25519PrivateKeyParameters requireSigner(Network network, Network expectedNetwork,
            String sender, byte[] seed) {
        if (network != expectedNetwork) {
            throw new IllegalArgumentException("Cardano network mismatch");
        }
        Ed25519PrivateKeyParameters key = privateKey(seed);
        if (!MessageDigest.isEqual(Blake2bUtil.blake2bHash224(key.generatePublicKey().getEncoded()),
                paymentKeyHash(parseKeyAddress(network, sender)))) {
            throw new IllegalArgumentException("Cardano seed does not match the sender payment credential");
        }
        return key;
    }

    // Shared only within the module's reviewed typed payment builders.
    static Signed signReviewedBody(TransactionBody body, Ed25519PrivateKeyParameters key) {
        byte[] publicKey = key.generatePublicKey().getEncoded();
        try {
            byte[] bodyBytes = CborSerializationUtil.serialize(body.serialize(Era.Conway));
            byte[] digest = Blake2bUtil.blake2bHash256(bodyBytes);
            Ed25519Signer signer = new Ed25519Signer();
            signer.init(true, key);
            signer.update(digest, 0, digest.length);
            VkeyWitness witness = new VkeyWitness(publicKey, signer.generateSignature());
            TransactionWitnessSet witnessSet = TransactionWitnessSet.builder()
                    .vkeyWitnesses(List.of(witness)).build();
            Transaction transaction = Transaction.builder().era(Era.Conway).body(body)
                    .witnessSet(witnessSet).build();
            return new Signed(HexUtil.encodeHexString(transaction.serialize()), HexUtil.encodeHexString(digest));
        } catch (AddressExcepion | CborSerializationException | CborException e) {
            throw new IllegalStateException("Cardano transaction serialization failed", e);
        }
    }

    static byte[] paymentKeyHash(Address address) {
        return address.getPaymentCredentialHash()
                .orElseThrow(() -> new IllegalArgumentException("Expected a Cardano payment credential"));
    }

    static Address parseKeyAddress(Network network, String value) {
        if (value == null || value.length() > 110 || !PAY_ADDRESS.matcher(value).matches()) {
            throw new IllegalArgumentException("Expected a lowercase Shelley payment address");
        }
        final Address address;
        try {
            address = new Address(value);
        } catch (RuntimeException malformed) {
            throw new IllegalArgumentException("Invalid Cardano address or checksum", malformed);
        }
        boolean test = network == Network.TESTNET;
        AddressType type = address.getAddressType();
        int length = address.getBytes().length;
        if (address.getNetwork().getNetworkId() != (test ? 0 : 1)
                || !address.getPrefix().equals(test ? "addr_test" : "addr")
                || !((type == AddressType.Base && length == 57) || (type == AddressType.Enterprise && length == 29))
                || !address.isPubKeyHashInPaymentPart()) {
            throw new IllegalArgumentException("Unsupported Cardano payment address or network mismatch");
        }
        return address;
    }

    static long lovelace(long value, String field) {
        if (value <= 0 || value > MAX_LOVELACE) {
            throw new IllegalArgumentException("Invalid Cardano " + field);
        }
        return value;
    }

    private static Ed25519PrivateKeyParameters privateKey(byte[] seed) {
        if (seed == null || seed.length != 32) {
            throw new IllegalArgumentException("Expected a raw 32-byte Cardano Ed25519 seed");
        }
        return new Ed25519PrivateKeyParameters(seed, 0);
    }

    public static final class Input {
        private final String transactionId;
        private final int outputIndex;
        private final long lovelace;
        private final String outputAddress;

        /** An outpoint and the reviewed address/value of its ADA-only output. */
        public Input(String transactionId, int outputIndex, long lovelace, String outputAddress) {
            if (transactionId == null || !INPUT_HASH.matcher(transactionId).matches()
                    || outputIndex < 0 || outputIndex > 65535) {
                throw new IllegalArgumentException("Invalid Cardano input outpoint");
            }
            this.transactionId = transactionId.toLowerCase(Locale.ROOT);
            this.outputIndex = outputIndex;
            this.lovelace = lovelace(lovelace, "input amount");
            this.outputAddress = outputAddress;
        }
    }

    public static final class Signed {
        private final String cborHex;
        private final String transactionId;

        private Signed(String cborHex, String transactionId) {
            this.cborHex = cborHex;
            this.transactionId = transactionId;
        }

        public String getCborHex() { return cborHex; }
        public String getTransactionId() { return transactionId; }
    }
}
