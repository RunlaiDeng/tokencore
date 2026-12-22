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

        byte[] mintData = requireAccount(mintSnapshot, mint, "mint");
        if (mintData.length != MINT_SIZE || !optionTag(mintData, 0) || !optionTag(mintData, 46)
                || mintData[45] != 1 || Byte.toUnsignedInt(mintData[44]) != decimals) {
            throw new IllegalArgumentException("Unsupported mint layout, state, extension, or decimals");
        }

        boolean token2022 = tokenProgram == SolanaTokenTransfer.Program.TOKEN_2022_NO_EXTRA_ACCOUNTS;
        byte[] source = requireTokenAccount(sourceSnapshot, sourceAta, payer, token2022);
        if (readU64(source, 64).compareTo(amount) < 0) {
            throw new IllegalArgumentException("Reviewed source ATA has insufficient tokens");
        }
        Objects.requireNonNull(recipientSnapshot, "reviewed recipient ATA snapshot or explicit absence")
                .ifPresent(snapshot -> requireTokenAccount(snapshot, recipientAta, recipient, token2022));
    }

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
                tokenIndex, 4, index(writable, sourceAta, 1), mintIndex, destinationIndex, 0, 10, TRANSFER_CHECKED});
        for (int i = 0; i < Long.BYTES; i++) out.write(amount.shiftRight(Byte.SIZE * i).intValue() & 255);
        out.write(decimals);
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
        byte[] data = requireAccount(snapshot, address, "ATA");
        boolean expectedLayout = token2022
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

    private byte[] requireAccount(AccountSnapshot snapshot, byte[] address, String role) {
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

    private static BigInteger readU64(byte[] value, int offset) {
        byte[] bytes = new byte[Long.BYTES];
        for (int i = 0; i < bytes.length; i++) bytes[bytes.length - 1 - i] = value[offset + i];
        return new BigInteger(1, bytes);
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
            if (data == null || data.length > IMMUTABLE_OWNER_ACCOUNT_SIZE) {
                throw new IllegalArgumentException("Unsupported Solana account snapshot size");
            }
            this.data = data.clone();
        }
    }
}
