package org.consenlabs.tokencore.wallet.transaction;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Objects;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.address.SolanaAddressCreator;
import org.consenlabs.tokencore.wallet.model.ChainType;

/** One checked SPL transfer between existing token accounts; no RPC, extensions, or broadcast. */
public final class SolanaTokenTransfer implements TransactionSigner {
    public enum Program {
        TOKEN_PROGRAM("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"),
        TOKEN_2022_NO_EXTRA_ACCOUNTS("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");

        private final byte[] address;

        Program(String address) {
            this.address = SolanaAddressCreator.decodeAddress(address);
        }

        byte[] addressBytes() {
            return address.clone();
        }
    }

    private static final int TRANSFER_CHECKED = 12;
    private static final byte[] ZERO = new byte[32];
    private final byte[] payer;
    private final byte[] source;
    private final byte[] destination;
    private final byte[] mint;
    private final byte[] blockhash;
    private final Program program;
    private final SolanaTransfer.Format format;
    private final BigInteger amount;
    private final int decimals;

    /**
     * The single signer is both fee payer and transfer authority. The source/destination
     * fields are token accounts, not wallet owner addresses. The caller must independently
     * confirm the mint, program, token accounts, authority and blockhash on the intended
     * cluster, and must not use this method for a Token-2022 flow requiring extension data,
     * extension instructions, or additional accounts.
     */
    public SolanaTokenTransfer(String feePayerAndAuthority, String sourceTokenAccount, String destinationTokenAccount,
            String mintAddress, BigInteger amount, int decimals, String recentBlockhash, Program program,
            SolanaTransfer.Format format) {
        this.payer = SolanaAddressCreator.decodeAddress(feePayerAndAuthority);
        this.source = SolanaAddressCreator.decodeAddress(sourceTokenAccount);
        this.destination = SolanaAddressCreator.decodeAddress(destinationTokenAccount);
        this.mint = SolanaAddressCreator.decodeAddress(mintAddress);
        this.blockhash = SolanaAddressCreator.decodeAddress(recentBlockhash);
        this.program = Objects.requireNonNull(program, "program");
        this.format = Objects.requireNonNull(format, "format");
        if (amount == null || amount.signum() <= 0 || amount.bitLength() > 64 || decimals < 0 || decimals > 255) {
            throw new IllegalArgumentException("Invalid SPL amount or mint decimals");
        }
        byte[][] accounts = {payer, source, destination, mint, program.address};
        for (int i = 0; i < accounts.length; i++) {
            if (Arrays.equals(accounts[i], ZERO)) {
                throw new IllegalArgumentException("SPL accounts cannot be the System Program");
            }
            for (int j = 0; j < i; j++) {
                if (Arrays.equals(accounts[i], accounts[j])) {
                    throw new IllegalArgumentException("Expected distinct SPL accounts");
                }
            }
        }
        if (Arrays.equals(blockhash, ZERO)) {
            throw new IllegalArgumentException("Expected a nonzero Solana recent blockhash");
        }
        this.amount = amount;
        this.decimals = decimals;
    }

    /**
     * Builds a checked transfer between existing associated accounts. The
     * signing payer is the source owner. This never creates the recipient's ATA.
     */
    public static SolanaTokenTransfer betweenExistingAssociatedAccounts(String senderOwner, String recipientOwner,
            String mintAddress, BigInteger amount, int decimals, String recentBlockhash, Program program,
            SolanaTransfer.Format format) {
        String source = SolanaAssociatedTokenAccount.deriveAddress(senderOwner, mintAddress, program);
        String destination = SolanaAssociatedTokenAccount.deriveAddress(recipientOwner, mintAddress, program);
        return new SolanaTokenTransfer(senderOwner, source, destination, mintAddress, amount, decimals,
                recentBlockhash, program, format);
    }

    public byte[] encodeUnsigned() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        boolean v0 = format == SolanaTransfer.Format.V0_STATIC_ACCOUNTS;
        if (v0) out.write(0x80);
        // Fee payer, two writable token accounts, two read-only accounts (program and mint).
        SolanaMessageSigning.write(out, new byte[] {1, 0, 2, 5});
        SolanaMessageSigning.write(out, payer);
        SolanaMessageSigning.write(out, source);
        SolanaMessageSigning.write(out, destination);
        SolanaMessageSigning.write(out, program.address);
        SolanaMessageSigning.write(out, mint);
        SolanaMessageSigning.write(out, blockhash);
        // Program at 3, instruction accounts source/mint/destination/authority, ten bytes of data.
        SolanaMessageSigning.write(out, new byte[] {1, 3, 4, 1, 4, 2, 0, 10, TRANSFER_CHECKED});
        for (int i = 0; i < Long.BYTES; i++) {
            out.write(amount.shiftRight(Byte.SIZE * i).intValue() & 255);
        }
        out.write(decimals);
        if (v0) out.write(0);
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
}
