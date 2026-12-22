package org.consenlabs.tokencore.wallet.transaction;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.address.SolanaAddressCreator;
import org.consenlabs.tokencore.wallet.model.ChainType;

/**
 * Signs one transaction with CreateIdempotent for the recipient ATA followed by TransferChecked.
 * A single wallet owns the source ATA and pays the transaction fee and any new ATA rent.
 * This offline builder never reads live state, estimates rent, broadcasts, or confirms a payment.
 */
public final class SolanaAtomicTokenPayment implements TransactionSigner {
    private static final byte[] SYSTEM_PROGRAM = new byte[32];
    private static final byte[] ASSOCIATED_PROGRAM =
            SolanaAddressCreator.decodeAddress(SolanaAssociatedTokenAccount.PROGRAM_ID);
    private static final int MINT_SIZE = 82;
    private static final int TOKEN_ACCOUNT_SIZE = 165;
    private static final int IMMUTABLE_OWNER_ACCOUNT_SIZE = 170;
    private static final int TOKEN_2022_ACCOUNT_TYPE = 2;
    private static final int IMMUTABLE_OWNER = 7;
    private static final int TRANSFER_CHECKED = 12;
    private static final int TRANSFER_FEE_EXTENSION = 26;
    private static final int TRANSFER_CHECKED_WITH_FEE = 1;

    private final byte[] payer;
    private final byte[] recipient;
    private final byte[] mint;
    private final byte[] sourceAta;
    private final byte[] recipientAta;
    private final byte[] program;
    private final byte[] blockhash;
    private final SolanaTransfer.Format format;
    private final BigInteger amount;
    private final int decimals;
    private final TransferFeeQuote transferFee;
    private final String sourceAddress;
    private final String recipientAddress;

    /**
     * Supply the intended mint, amount (in raw units), expected decimals and fresh blockhash.
     * Use a single trusted account-state read on the intended cluster for the mint and both ATAs.
     * Pass Optional.empty() only after confirming the recipient ATA is absent. Mint extension
     * data or token-account extensions other than Token-2022's automatic ImmutableOwner are
     * refused. This is not a substitute for a fresh preflight, funding/rent check or confirmation.
     */
    public SolanaAtomicTokenPayment(String senderOwner, String recipientOwner, String mintAddress,
            BigInteger amount, int expectedDecimals, String recentBlockhash, SolanaTokenTransfer.Program tokenProgram,
            SolanaTransfer.Format format, AccountSnapshot mintSnapshot, AccountSnapshot sourceSnapshot,
            Optional<AccountSnapshot> recipientSnapshot) {
        this(senderOwner, recipientOwner, mintAddress, amount, expectedDecimals, recentBlockhash, tokenProgram,
                format, mintSnapshot, sourceSnapshot, recipientSnapshot, null);
    }

    private SolanaAtomicTokenPayment(String senderOwner, String recipientOwner, String mintAddress,
            BigInteger amount, int expectedDecimals, String recentBlockhash, SolanaTokenTransfer.Program tokenProgram,
            SolanaTransfer.Format format, AccountSnapshot mintSnapshot, AccountSnapshot sourceSnapshot,
            Optional<AccountSnapshot> recipientSnapshot, TransferFeeQuote reviewedFee) {
        payer = SolanaAddressCreator.decodeAddress(senderOwner);
        recipient = SolanaAddressCreator.decodeAddress(recipientOwner);
        mint = SolanaAddressCreator.decodeAddress(mintAddress);
        program = Objects.requireNonNull(tokenProgram, "token program").addressBytes();
        this.format = Objects.requireNonNull(format, "format");
        blockhash = SolanaAddressCreator.decodeAddress(recentBlockhash);
        if (Arrays.equals(payer, recipient) || Arrays.equals(blockhash, SYSTEM_PROGRAM)) {
            throw new IllegalArgumentException("Require distinct Solana owners and a nonzero recent blockhash");
        }
        if (amount == null || amount.signum() <= 0 || amount.bitLength() > 64
                || expectedDecimals < 0 || expectedDecimals > 255) {
            throw new IllegalArgumentException("Invalid token amount or expected mint decimals");
        }
        this.amount = amount;
        decimals = expectedDecimals;
        sourceAddress = SolanaAssociatedTokenAccount.deriveAddress(senderOwner, mintAddress, tokenProgram);
        recipientAddress = SolanaAssociatedTokenAccount.deriveAddress(recipientOwner, mintAddress, tokenProgram);
        sourceAta = SolanaAddressCreator.decodeAddress(sourceAddress);
        recipientAta = SolanaAddressCreator.decodeAddress(recipientAddress);
        byte[][] accounts = {payer, sourceAta, recipientAta, recipient, mint, ASSOCIATED_PROGRAM, SYSTEM_PROGRAM, program};
        for (int i = 1; i < accounts.length; i++) {
            for (int j = 0; j < i; j++) {
                if (Arrays.equals(accounts[i], accounts[j])) {
                    throw new IllegalArgumentException("Overlapping Solana payment accounts");
                }
            }
        }

        byte[] mintData = requireAccount(mintSnapshot, mint, program, "mint");
        transferFee = reviewedFee;
        if (transferFee == null) {
            if (mintData.length != MINT_SIZE) {
                throw new IllegalArgumentException("The ordinary payment profile does not support mint extensions");
            }
            requireInitializedMint(mintData, decimals);
        } else {
            TransferFeeQuote current = quoteToken2022TransferFee(mintAddress, amount, decimals,
                    transferFee.observedEpoch, mintSnapshot);
            if (!current.matches(transferFee)) {
                throw new IllegalArgumentException("Reviewed Token-2022 fee quote has changed");
            }
        }

        boolean token2022 = tokenProgram == SolanaTokenTransfer.Program.TOKEN_2022_NO_EXTRA_ACCOUNTS;
        byte[] source = requireTokenAccount(sourceSnapshot, sourceAta, payer, token2022);
        if (SolanaToken2022TransferFees.readU64(source, 64).compareTo(amount) < 0) {
            throw new IllegalArgumentException("Reviewed source ATA has insufficient tokens");
        }
        Objects.requireNonNull(recipientSnapshot, "reviewed recipient ATA snapshot or explicit absence")
                .ifPresent(snapshot -> requireTokenAccount(snapshot, recipientAta, recipient, token2022));
    }

    /**
     * Calculates an unsigned, reviewable gross/fee/net quote from one trusted fee mint snapshot and epoch.
     * The mint may have exactly TransferFeeConfig; any additional extension is rejected.
     */
    public static TransferFeeQuote quoteToken2022TransferFee(String mintAddress, BigInteger gross,
            int expectedDecimals, BigInteger observedEpoch, AccountSnapshot mintSnapshot) {
        SolanaToken2022TransferFees.requireU64(gross, "gross Token-2022 amount");
        if (gross.signum() == 0 || expectedDecimals < 0 || expectedDecimals > 255) {
            throw new IllegalArgumentException("Invalid gross amount or expected Token-2022 decimals");
        }
        byte[] address = SolanaAddressCreator.decodeAddress(mintAddress);
        if (Arrays.equals(address, SYSTEM_PROGRAM) || Arrays.equals(address, ASSOCIATED_PROGRAM)
                || Arrays.equals(address, SolanaTokenTransfer.Program.TOKEN_PROGRAM.addressBytes())
                || Arrays.equals(address, SolanaTokenTransfer.Program.TOKEN_2022_NO_EXTRA_ACCOUNTS.addressBytes())) {
            throw new IllegalArgumentException("Expected a Token-2022 mint, not a program address");
        }
        byte[] data = requireAccount(mintSnapshot, address,
                SolanaTokenTransfer.Program.TOKEN_2022_NO_EXTRA_ACCOUNTS.addressBytes(), "fee-bearing mint");
        SolanaToken2022TransferFees.Schedule schedule = SolanaToken2022TransferFees.schedule(data, observedEpoch);
        requireInitializedMint(data, expectedDecimals);
        BigInteger fee = schedule.apply(gross);
        if (fee.compareTo(gross) >= 0) {
            throw new IllegalArgumentException("Transfer fee would leave no token amount for the recipient");
        }
        return new TransferFeeQuote(mintAddress, expectedDecimals, observedEpoch, gross, fee, schedule);
    }

    /**
     * Explicitly opts into fee-bearing Token-2022. The approved quote fixes the
     * gross amount, decimals and expected fee encoded in TransferCheckedWithFee.
     */
    public static SolanaAtomicTokenPayment withToken2022TransferFee(String senderOwner, String recipientOwner,
            TransferFeeQuote reviewedQuote, String recentBlockhash, SolanaTransfer.Format format,
            AccountSnapshot mintSnapshot, AccountSnapshot sourceSnapshot, Optional<AccountSnapshot> recipientSnapshot) {
        Objects.requireNonNull(reviewedQuote, "reviewed Token-2022 fee quote");
        return new SolanaAtomicTokenPayment(senderOwner, recipientOwner, reviewedQuote.mintAddress,
                reviewedQuote.grossAmount, reviewedQuote.decimals, recentBlockhash,
                SolanaTokenTransfer.Program.TOKEN_2022_NO_EXTRA_ACCOUNTS, format, mintSnapshot,
                sourceSnapshot, recipientSnapshot, reviewedQuote);
    }

    /** Present only for the explicit fee-bearing Token-2022 profile. */
    public Optional<TransferFeeQuote> transferFeeQuote() { return Optional.ofNullable(transferFee); }

    public String sourceTokenAccount() { return sourceAddress; }
    public String recipientTokenAccount() { return recipientAddress; }

    /** Exact legacy or static-account v0 message, with the recipient's ATA create as the first instruction. */
    public byte[] encodeUnsigned() {
        // Match the Rust Solana SDK's unsigned address order within writable/read-only groups.
        byte[][] writable = {sourceAta, recipientAta};
        byte[][] readonly = {ASSOCIATED_PROGRAM, recipient, mint, SYSTEM_PROGRAM, program};
        Arrays.sort(writable, SolanaAtomicTokenPayment::compareUnsignedBytes);
        Arrays.sort(readonly, SolanaAtomicTokenPayment::compareUnsignedBytes);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        boolean v0 = format == SolanaTransfer.Format.V0_STATIC_ACCOUNTS;
        if (v0) out.write(0x80);
        SolanaMessageSigning.write(out, new byte[]{1, 0, 5, 8});
        SolanaMessageSigning.write(out, payer);
        for (byte[] address : writable) SolanaMessageSigning.write(out, address);
        for (byte[] address : readonly) SolanaMessageSigning.write(out, address);
        SolanaMessageSigning.write(out, blockhash);

        byte destinationIndex = index(writable, recipientAta, 1);
        byte mintIndex = index(readonly, mint, 3);
        byte tokenIndex = index(readonly, program, 3);
        SolanaMessageSigning.write(out, new byte[]{2,
                index(readonly, ASSOCIATED_PROGRAM, 3), 6, 0, destinationIndex,
                index(readonly, recipient, 3), mintIndex, index(readonly, SYSTEM_PROGRAM, 3), tokenIndex, 1, 1,
                tokenIndex, 4, index(writable, sourceAta, 1), mintIndex, destinationIndex, 0});
        if (transferFee == null) {
            out.write(10);
            out.write(TRANSFER_CHECKED);
        } else {
            out.write(19);
            out.write(TRANSFER_FEE_EXTENSION);
            out.write(TRANSFER_CHECKED_WITH_FEE);
        }
        writeU64(out, amount);
        out.write(decimals);
        if (transferFee != null) writeU64(out, transferFee.expectedFee);
        if (v0) out.write(0); // no address lookup table
        return out.toByteArray();
    }

    public TxSignResult sign(byte[] signerSeed) {
        return SolanaMessageSigning.sign(payer, encodeUnsigned(), signerSeed);
    }

    @Override
    public TxSignResult signTransaction(String chainId, String password, Wallet wallet) {
        if (!ChainType.SOLANA.equals(wallet.getMetadata().getChainType())) {
            throw new IllegalArgumentException("Expected a Solana keystore");
        }
        byte[] seed = wallet.decryptMainKey(password);
        try {
            return sign(seed);
        } finally {
            Arrays.fill(seed, (byte) 0);
        }
    }

    private byte[] requireTokenAccount(AccountSnapshot snapshot, byte[] address, byte[] authority, boolean token2022) {
        byte[] data = requireAccount(snapshot, address, program, "ATA");
        boolean expectedLayout = transferFee != null ? SolanaToken2022TransferFees.isSupportedAta(data) : token2022
                ? data.length == IMMUTABLE_OWNER_ACCOUNT_SIZE && data[165] == TOKEN_2022_ACCOUNT_TYPE
                    && data[166] == IMMUTABLE_OWNER && data[167] == 0 && data[168] == 0 && data[169] == 0
                : data.length == TOKEN_ACCOUNT_SIZE;
        if (!expectedLayout || !Arrays.equals(mint, Arrays.copyOfRange(data, 0, 32))
                || !Arrays.equals(authority, Arrays.copyOfRange(data, 32, 64)) || data[108] != 1
                || !optionTag(data, 72) || !optionTag(data, 109) || data[109] != 0 || !optionTag(data, 129)) {
            throw new IllegalArgumentException("Unsupported ATA mint, owner, state, wrapped native balance, or extension");
        }
        return data;
    }

    private static byte[] requireAccount(AccountSnapshot snapshot, byte[] address, byte[] program, String role) {
        if (snapshot == null || snapshot.executable || !Arrays.equals(address, snapshot.address)
                || !Arrays.equals(program, snapshot.programOwner)) {
            throw new IllegalArgumentException("Invalid reviewed Solana " + role + " address or token program");
        }
        return snapshot.data;
    }

    private static boolean optionTag(byte[] data, int offset) {
        return (data[offset] == 0 || data[offset] == 1)
                && data[offset + 1] == 0 && data[offset + 2] == 0 && data[offset + 3] == 0;
    }

    private static void writeU64(ByteArrayOutputStream out, BigInteger value) {
        for (int i = 0; i < Long.BYTES; i++) out.write(value.shiftRight(Byte.SIZE * i).intValue() & 255);
    }

    private static void requireInitializedMint(byte[] data, int decimals) {
        if (data[45] != 1 || Byte.toUnsignedInt(data[44]) != decimals || !optionTag(data, 0) || !optionTag(data, 46)) {
            throw new IllegalArgumentException("Invalid initialized Token mint or decimals");
        }
    }

    private static int compareUnsignedBytes(byte[] a, byte[] b) {
        for (int i = 0; i < a.length; i++) {
            int result = Integer.compare(Byte.toUnsignedInt(a[i]), Byte.toUnsignedInt(b[i]));
            if (result != 0) return result;
        }
        return 0;
    }

    private static byte index(byte[][] group, byte[] key, int start) {
        for (int i = 0; i < group.length; i++) if (Arrays.equals(group[i], key)) return (byte) (start + i);
        throw new IllegalStateException("Missing fixed Solana message account");
    }

    /** Immutable quote in raw token units. An observed epoch is not a signed runtime field. */
    public static final class TransferFeeQuote {
        private final String mintAddress;
        private final int decimals;
        private final BigInteger observedEpoch;
        private final BigInteger grossAmount;
        private final BigInteger expectedFee;
        private final SolanaToken2022TransferFees.Schedule schedule;

        private TransferFeeQuote(String mintAddress, int decimals, BigInteger observedEpoch, BigInteger grossAmount,
                BigInteger expectedFee, SolanaToken2022TransferFees.Schedule schedule) {
            this.mintAddress = mintAddress;
            this.decimals = decimals;
            this.observedEpoch = observedEpoch;
            this.grossAmount = grossAmount;
            this.expectedFee = expectedFee;
            this.schedule = schedule;
        }

        public String mintAddress() { return mintAddress; }
        public int decimals() { return decimals; }
        public BigInteger observedEpoch() { return observedEpoch; }
        public BigInteger feeScheduleStartEpoch() { return schedule.epoch; }
        public int feeBasisPoints() { return schedule.bps; }
        public BigInteger maximumFee() { return schedule.cap; }
        public BigInteger grossAmount() { return grossAmount; }
        public BigInteger expectedFee() { return expectedFee; }
        public BigInteger netAmount() { return grossAmount.subtract(expectedFee); }

        private boolean matches(TransferFeeQuote reviewed) {
            return mintAddress.equals(reviewed.mintAddress) && decimals == reviewed.decimals
                    && observedEpoch.equals(reviewed.observedEpoch) && grossAmount.equals(reviewed.grossAmount)
                    && expectedFee.equals(reviewed.expectedFee) && schedule.epoch.equals(reviewed.schedule.epoch)
                    && schedule.bps == reviewed.schedule.bps && schedule.cap.equals(reviewed.schedule.cap);
        }
    }

    /** A bounded, defensively copied RPC account snapshot, not a proof of chain state. */
    public static final class AccountSnapshot {
        private final byte[] address;
        private final byte[] programOwner;
        private final boolean executable;
        private final byte[] data;

        public AccountSnapshot(String address, String programOwner, boolean executable, byte[] data) {
            this.address = SolanaAddressCreator.decodeAddress(address);
            this.programOwner = SolanaAddressCreator.decodeAddress(programOwner);
            this.executable = executable;
            if (data == null || data.length > SolanaToken2022TransferFees.MINT_ACCOUNT_SIZE) {
                throw new IllegalArgumentException("Unsupported Solana account snapshot size");
            }
            this.data = data.clone();
        }
    }
}
