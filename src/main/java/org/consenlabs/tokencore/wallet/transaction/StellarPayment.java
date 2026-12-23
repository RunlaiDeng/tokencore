package org.consenlabs.tokencore.wallet.transaction;

import java.math.BigDecimal;
import java.math.BigInteger;
import org.consenlabs.tokencore.wallet.address.StellarAddressCreator;
import org.stellar.sdk.Asset;
import org.stellar.sdk.AssetTypeNative;
import org.stellar.sdk.operations.PaymentOperation;

/** One standard classic Stellar Payment, built entirely offline for an existing G-address account. */
public final class StellarPayment {
    public enum Network { PUBLIC, TESTNET }

    private final StellarOfflineTransaction transaction;
    private final String recipient;
    private final Asset asset;
    private final BigDecimal amount;

    /**
     * Native XLM payment. Supplies the exact transaction sequence, not the current account sequence.
     * The caller must use a trusted network source for current sequence, fee and time.
     */
    public StellarPayment(Network network, String sender, String recipient, long stroops,
            long sequence, long baseFee, long expiresAt, BigInteger memoId) {
        this(network, sender, recipient, new AssetTypeNative(), stroops, sequence, baseFee, expiresAt, memoId);
    }

    /**
     * Transfers an identified classic issued asset between two distinct holders. Amount is in
     * seven-decimal base units, not converted from an external token's decimal precision.
     * The issuer and exact case-sensitive code must both be supplied and reviewed.
     * Caller independently confirms both authorized trustlines, balances, receiving capacity,
     * source XLM fee/reserve, sequence and expiry. A payment to/from the issuer is intentionally
     * rejected here: this method is not a token issuance or redemption API.
     */
    public static StellarPayment issuedAsset(Network network, String sender, String recipient,
            String assetCode, String issuer, long amountUnits,
            long sequence, long baseFee, long expiresAt, BigInteger memoId) {
        Asset asset = StellarOfflineTransaction.creditAsset(assetCode, issuer);
        if (issuer.equals(sender) || issuer.equals(recipient) || (sender != null && sender.equals(recipient))) {
            throw new IllegalArgumentException("Issued-asset payment requires distinct non-issuer holders");
        }
        return new StellarPayment(network, sender, recipient, asset, amountUnits,
                sequence, baseFee, expiresAt, memoId);
    }

    private StellarPayment(Network network, String sender, String recipient, Asset asset, long units,
            long sequence, long baseFee, long expiresAt, BigInteger memoId) {
        transaction = new StellarOfflineTransaction(network, sender, sequence, baseFee, expiresAt, memoId);
        if (!StellarAddressCreator.isValid(recipient)) {
            throw new IllegalArgumentException("Expected a standard Stellar recipient G-address");
        }
        this.recipient = recipient;
        this.asset = asset;
        this.amount = StellarOfflineTransaction.positiveAssetUnits(units);
    }

    /** Rejects a mismatched network or sender before signing. Does not access RPC or broadcast. */
    public Signed sign(Network expectedNetwork, byte[] seed) {
        return transaction.sign(expectedNetwork, seed,
                PaymentOperation.builder().destination(recipient).asset(asset).amount(amount).build());
    }

    public static final class Signed {
        private final String envelopeXdrBase64;
        private final String transactionHashHex;

        Signed(String envelopeXdrBase64, String transactionHashHex) {
            this.envelopeXdrBase64 = envelopeXdrBase64;
            this.transactionHashHex = transactionHashHex;
        }

        public String getEnvelopeXdrBase64() { return envelopeXdrBase64; }
        public String getTransactionHashHex() { return transactionHashHex; }
    }
}
