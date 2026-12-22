package org.consenlabs.tokencore.wallet.transaction;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.Objects;
import org.consenlabs.tokencore.wallet.address.StellarAddressCreator;
import org.stellar.sdk.Account;
import org.stellar.sdk.AssetTypeNative;
import org.stellar.sdk.KeyPair;
import org.stellar.sdk.Memo;
import org.stellar.sdk.Transaction;
import org.stellar.sdk.TransactionBuilder;
import org.stellar.sdk.TransactionPreconditions;
import org.stellar.sdk.TimeBounds;
import org.stellar.sdk.operations.PaymentOperation;

/** One standard Stellar native XLM Payment from an existing Ed25519 account, built entirely offline. */
public final class StellarPayment {
    public enum Network { PUBLIC, TESTNET }

    private final Network network;
    private final String sender;
    private final String recipient;
    private final long stroops;
    private final long sequence;
    private final long baseFee;
    private final long expiresAt;
    private final BigInteger memoId;

    /**
     * Supplies the exact transaction sequence, not the current account sequence.
     * The caller must use a trusted network source for current sequence, fee and time.
     */
    public StellarPayment(Network network, String sender, String recipient, long stroops,
            long sequence, long baseFee, long expiresAt, BigInteger memoId) {
        this.network = Objects.requireNonNull(network, "network");
        if (!StellarAddressCreator.isValid(sender) || !StellarAddressCreator.isValid(recipient)) {
            throw new IllegalArgumentException("Expected standard Stellar G-addresses");
        }
        if (stroops <= 0 || sequence <= 0 || baseFee < 100 || baseFee > 0xffff_ffffL || expiresAt <= 0) {
            throw new IllegalArgumentException("Invalid Stellar payment amount, sequence, fee, or expiry");
        }
        if (memoId != null && (memoId.signum() < 0 || memoId.bitLength() > 64)) {
            throw new IllegalArgumentException("Stellar memo ID must be uint64");
        }
        this.sender = sender;
        this.recipient = recipient;
        this.stroops = stroops;
        this.sequence = sequence;
        this.baseFee = baseFee;
        this.expiresAt = expiresAt;
        this.memoId = memoId;
    }

    /** Rejects a mismatched network or sender before signing. */
    public Signed sign(Network expectedNetwork, byte[] seed) {
        if (network != expectedNetwork) {
            throw new IllegalArgumentException("Stellar network mismatch");
        }
        if (seed == null || seed.length != 32) {
            throw new IllegalArgumentException("Expected a raw 32-byte Stellar Ed25519 seed");
        }
        KeyPair key = KeyPair.fromSecretSeed(seed);
        if (!sender.equals(key.getAccountId())) {
            throw new IllegalArgumentException("Stellar seed does not match the sender");
        }
        org.stellar.sdk.Network sdkNetwork = network == Network.PUBLIC
                ? org.stellar.sdk.Network.PUBLIC : org.stellar.sdk.Network.TESTNET;
        TransactionBuilder builder = new TransactionBuilder(new Account(sender, sequence - 1), sdkNetwork)
                .setBaseFee(baseFee)
                .addPreconditions(TransactionPreconditions.builder().timeBounds(new TimeBounds(0, expiresAt)).build())
                .addOperation(PaymentOperation.builder().destination(recipient)
                        .asset(new AssetTypeNative()).amount(BigDecimal.valueOf(stroops, 7)).build());
        if (memoId != null) {
            builder.addMemo(Memo.id(memoId));
        }
        Transaction transaction = builder.build();
        transaction.sign(key);
        return new Signed(transaction.toEnvelopeXdrBase64(), transaction.hashHex());
    }

    public static final class Signed {
        private final String envelopeXdrBase64;
        private final String transactionHashHex;

        private Signed(String envelopeXdrBase64, String transactionHashHex) {
            this.envelopeXdrBase64 = envelopeXdrBase64;
            this.transactionHashHex = transactionHashHex;
        }

        public String getEnvelopeXdrBase64() { return envelopeXdrBase64; }
        public String getTransactionHashHex() { return transactionHashHex; }
    }
}
