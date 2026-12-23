package org.consenlabs.tokencore.wallet.transaction;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Objects;
import org.consenlabs.tokencore.wallet.address.StellarAddressCreator;
import org.stellar.sdk.Account;
import org.stellar.sdk.Asset;
import org.stellar.sdk.KeyPair;
import org.stellar.sdk.Memo;
import org.stellar.sdk.Transaction;
import org.stellar.sdk.TransactionBuilder;
import org.stellar.sdk.TransactionPreconditions;
import org.stellar.sdk.TimeBounds;
import org.stellar.sdk.operations.Operation;

/** Package-private single-operation envelope shared by the bounded Stellar builders. */
final class StellarOfflineTransaction {
    private final StellarPayment.Network network;
    private final String source;
    private final long sequence;
    private final long baseFee;
    private final long expiresAt;
    private final BigInteger memoId;

    StellarOfflineTransaction(StellarPayment.Network network, String source, long sequence, long baseFee,
            long expiresAt, BigInteger memoId) {
        this.network = Objects.requireNonNull(network, "network");
        if (!StellarAddressCreator.isValid(source)) {
            throw new IllegalArgumentException("Expected a standard Stellar source G-address");
        }
        if (sequence <= 0 || baseFee < 100 || baseFee > 0xffff_ffffL || expiresAt <= 0) {
            throw new IllegalArgumentException("Invalid Stellar sequence, base fee, or expiry");
        }
        if (memoId != null && (memoId.signum() < 0 || memoId.bitLength() > 64)) {
            throw new IllegalArgumentException("Stellar memo ID must be uint64");
        }
        this.source = source;
        this.sequence = sequence;
        this.baseFee = baseFee;
        this.expiresAt = expiresAt;
        this.memoId = memoId;
    }

    static Asset creditAsset(String assetCode, String issuer) {
        if (assetCode == null || !assetCode.matches("[A-Za-z0-9]{1,12}")) {
            throw new IllegalArgumentException("Expected a 1–12 character ASCII alphanumeric Stellar asset code");
        }
        if (!StellarAddressCreator.isValid(issuer)) {
            throw new IllegalArgumentException("Expected a standard Stellar issuer G-address");
        }
        return Asset.createNonNativeAsset(assetCode, issuer);
    }

    static BigDecimal positiveAssetUnits(long units) {
        if (units <= 0) {
            throw new IllegalArgumentException("Stellar amount or limit must be positive");
        }
        return BigDecimal.valueOf(units, 7);
    }

    StellarPayment.Signed sign(StellarPayment.Network expectedNetwork, byte[] seed, Operation operation) {
        if (network != expectedNetwork) {
            throw new IllegalArgumentException("Stellar network mismatch");
        }
        if (seed == null || seed.length != 32) {
            throw new IllegalArgumentException("Expected a raw 32-byte Stellar Ed25519 seed");
        }
        byte[] workingSeed = seed.clone();
        try {
            KeyPair key = KeyPair.fromSecretSeed(workingSeed);
            if (!source.equals(key.getAccountId())) {
                throw new IllegalArgumentException("Stellar seed does not match the source");
            }
            org.stellar.sdk.Network sdkNetwork = network == StellarPayment.Network.PUBLIC
                    ? org.stellar.sdk.Network.PUBLIC : org.stellar.sdk.Network.TESTNET;
            TransactionBuilder builder = new TransactionBuilder(new Account(source, sequence - 1), sdkNetwork)
                    .setBaseFee(baseFee)
                    .addPreconditions(TransactionPreconditions.builder().timeBounds(new TimeBounds(0, expiresAt)).build())
                    .addOperation(operation);
            if (memoId != null) {
                builder.addMemo(Memo.id(memoId));
            }
            Transaction transaction = builder.build();
            transaction.sign(key);
            return new StellarPayment.Signed(transaction.toEnvelopeXdrBase64(), transaction.hashHex());
        } finally {
            Arrays.fill(workingSeed, (byte) 0);
        }
    }
}
