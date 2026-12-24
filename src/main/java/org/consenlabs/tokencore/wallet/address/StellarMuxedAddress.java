package org.consenlabs.tokencore.wallet.address;

import java.math.BigInteger;
import org.stellar.sdk.MuxedAccount;

/** A canonical Stellar SEP-23 M-address: a base G-address and a distinct unsigned routing ID. */
public final class StellarMuxedAddress {
    private final String address;
    private final String baseAccount;
    private final BigInteger id;

    private StellarMuxedAddress(String address, String baseAccount, BigInteger id) {
        this.address = address;
        this.baseAccount = baseAccount;
        this.id = id;
    }

    /** Decodes an M-address without trimming, case-folding, or dropping its ID. */
    public static StellarMuxedAddress parse(String address) {
        if (address == null || !address.matches("M[A-Z2-7]{68}")) {
            throw new IllegalArgumentException("Expected a canonical Stellar recipient M-address");
        }
        MuxedAccount account = new MuxedAccount(address);
        if (account.getMuxedId() == null || !address.equals(account.getAddress())) {
            throw new IllegalArgumentException("Expected a canonical Stellar recipient M-address");
        }
        return new StellarMuxedAddress(address, account.getAccountId(), account.getMuxedId());
    }

    /** Derives the reviewed M-address from its G-address and ID in 0…2^64−1. */
    public static StellarMuxedAddress of(String baseAccount, BigInteger id) {
        if (!StellarAddressCreator.isValid(baseAccount) || id == null || id.signum() < 0 || id.bitLength() > 64) {
            throw new IllegalArgumentException("Expected a Stellar base G-address and uint64 muxed ID");
        }
        return parse(new MuxedAccount(baseAccount, id).getAddress());
    }

    public String getAddress() { return address; }

    /** The matching on-ledger account for account, balance and trustline queries. */
    public String getBaseAccount() { return baseAccount; }

    /** The destination routing identifier; zero is an explicit ID, not an absent ID. */
    public BigInteger getId() { return id; }
}
