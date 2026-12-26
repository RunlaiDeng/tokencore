package org.consenlabs.tokencore.wallet.transaction;

import java.math.BigDecimal;
import org.consenlabs.tokencore.wallet.address.StellarAddressCreator;
import org.stellar.sdk.operations.CreateAccountOperation;

/** One explicit, unsponsored classic Stellar CreateAccount operation, prepared offline. */
public final class StellarAccountCreation {
    private final StellarOfflineTransaction transaction;
    private final String destination;
    private final BigDecimal startingBalance;

    /**
     * Prepare a new, distinct G-address account with native XLM, without a memo, sponsorship,
     * alternate operation source, or fee bump. Amount and reviewed ledger base reserve are in
     * stroops (one ten-millionth of an XLM). The reserve is a caller-side validation input, not a
     * field in XDR. Before signing, independently check the destination is not yet funded and
     * that the source can cover the starting balance and fee while preserving its own reserves
     * and liabilities. Read the current base reserve on the explicitly selected network.
     */
    public StellarAccountCreation(StellarPayment.Network network, String source, String destination,
            long startingBalanceStroops, long reviewedBaseReserveStroops, long sequence, long baseFee,
            long expiresAt) {
        this.transaction = new StellarOfflineTransaction(network, source, sequence, baseFee, expiresAt, null);
        if (!StellarAddressCreator.isValid(destination) || source.equals(destination)) {
            throw new IllegalArgumentException("Expected a distinct Stellar destination G-address");
        }
        if (reviewedBaseReserveStroops <= 0 || reviewedBaseReserveStroops > 0xffff_ffffL
                || startingBalanceStroops < 2 * reviewedBaseReserveStroops
                || startingBalanceStroops > Long.MAX_VALUE - baseFee) {
            throw new IllegalArgumentException("Stellar starting balance must cover two reviewed base reserves and fit with the fee");
        }
        this.destination = destination;
        this.startingBalance = StellarOfflineTransaction.positiveAssetUnits(startingBalanceStroops);
    }

    /** Sign with the source Ed25519 seed for the explicitly selected network. Does not broadcast. */
    public StellarPayment.Signed sign(StellarPayment.Network expectedNetwork, byte[] sourceSeed) {
        return transaction.sign(expectedNetwork, sourceSeed, CreateAccountOperation.builder()
                .destination(destination).startingBalance(startingBalance).build());
    }
}
