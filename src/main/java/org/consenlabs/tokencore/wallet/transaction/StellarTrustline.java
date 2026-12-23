package org.consenlabs.tokencore.wallet.transaction;

import java.math.BigDecimal;
import java.math.BigInteger;
import org.stellar.sdk.ChangeTrustAsset;
import org.stellar.sdk.operations.ChangeTrustOperation;

/** One explicitly selected positive-limit classic Stellar ChangeTrust operation, prepared offline. */
public final class StellarTrustline {
    private final StellarOfflineTransaction transaction;
    private final ChangeTrustAsset asset;
    private final BigDecimal limit;

    /**
     * Set a positive trustline limit for the exact code and issuer. This may create the line or
     * change its existing limit. The holder must not be the issuer. The limit is measured in
     * seven-decimal base units. Review existing liabilities/balance, owner authorization, issuer
     * status and XLM reserve/fee conditions before signing. Zero-limit removal is not supported.
     */
    public StellarTrustline(StellarPayment.Network network, String holder, String assetCode,
            String issuer, long limitUnits, long sequence, long baseFee, long expiresAt, BigInteger memoId) {
        this.transaction = new StellarOfflineTransaction(network, holder, sequence, baseFee, expiresAt, memoId);
        this.asset = new ChangeTrustAsset(StellarOfflineTransaction.creditAsset(assetCode, issuer));
        if (issuer.equals(holder)) {
            throw new IllegalArgumentException("Stellar issuer cannot open a trustline to its own asset");
        }
        this.limit = StellarOfflineTransaction.positiveAssetUnits(limitUnits);
    }

    /** Does not submit the trustline, obtain issuer approval, or create an account. */
    public StellarPayment.Signed sign(StellarPayment.Network expectedNetwork, byte[] holderSeed) {
        return transaction.sign(expectedNetwork, holderSeed,
                ChangeTrustOperation.builder().asset(asset).limit(limit).build());
    }
}
