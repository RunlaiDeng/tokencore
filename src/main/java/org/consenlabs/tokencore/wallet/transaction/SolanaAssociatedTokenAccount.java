package org.consenlabs.tokencore.wallet.transaction;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import java.util.Objects;
import org.bitcoinj.core.Base58;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.address.SolanaAddressCreator;
import org.consenlabs.tokencore.wallet.model.ChainType;

/**
 * Prepares one offline CreateIdempotent associated-token-account instruction.
 * This does not send a payment, fetch state, choose a token program or query rent.
 */
public final class SolanaAssociatedTokenAccount implements TransactionSigner {
    public static final String PROGRAM_ID = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

    private static final byte[] ASSOCIATED_PROGRAM = SolanaAddressCreator.decodeAddress(PROGRAM_ID);
    private static final byte[] SYSTEM_PROGRAM = new byte[32];
    private static final byte[] CLASSIC_TOKEN_PROGRAM = SolanaTokenTransfer.Program.TOKEN_PROGRAM.addressBytes();
    private static final byte[] TOKEN_2022 = SolanaTokenTransfer.Program.TOKEN_2022_NO_EXTRA_ACCOUNTS.addressBytes();
    private final byte[] payer;
    private final byte[] owner;
    private final byte[] mint;
    private final byte[] associated;
    private final byte[] recentBlockhash;
    private final byte[] tokenProgram;
    private final SolanaTransfer.Format format;

    /**
     * An off-curve owner is typically a program address. It is rejected unless
     * explicitly approved here. The payer is the only signer. Confirm mint ownership,
     * cluster, required rent and funding independently before signing.
     */
    public SolanaAssociatedTokenAccount(String payerAddress, String ownerAddress, String mintAddress,
            String recentBlockhash, SolanaTokenTransfer.Program program, SolanaTransfer.Format format,
            boolean allowProgramOwner) {
        payer = SolanaAddressCreator.decodeAddress(payerAddress);
        owner = SolanaAddressCreator.decodeAddress(ownerAddress);
        mint = SolanaAddressCreator.decodeAddress(mintAddress);
        tokenProgram = programBytes(program);
        this.recentBlockhash = SolanaAddressCreator.decodeAddress(recentBlockhash);
        this.format = Objects.requireNonNull(format, "format");
        validateMintAndOwner(owner, mint, allowProgramOwner);
        if (!SolanaProgramAddresses.isOnCurve(payer) || isReserved(payer) || Arrays.equals(payer, mint)) {
            throw new IllegalArgumentException("Expected a fee-payer signing account distinct from the mint and programs");
        }
        if (Arrays.equals(this.recentBlockhash, SYSTEM_PROGRAM)) {
            throw new IllegalArgumentException("Expected a nonzero Solana recent blockhash");
        }
        associated = SolanaProgramAddresses.associatedAddress(owner, tokenProgram, mint, ASSOCIATED_PROGRAM);
        if (Arrays.equals(associated, payer) || Arrays.equals(associated, owner)
                || Arrays.equals(associated, mint) || isReserved(associated)) {
            throw new IllegalArgumentException("Associated account overlaps another transaction role");
        }
    }

    /** Derives the specified token program's ATA without assuming it already exists. */
    public static String deriveAddress(String ownerAddress, String mintAddress, SolanaTokenTransfer.Program program) {
        return deriveAddress(ownerAddress, mintAddress, program, false);
    }

    /** Off-curve ownership must be explicitly chosen by the caller. */
    public static String deriveAddress(String ownerAddress, String mintAddress, SolanaTokenTransfer.Program program,
            boolean allowProgramOwner) {
        byte[] owner = SolanaAddressCreator.decodeAddress(ownerAddress);
        byte[] mint = SolanaAddressCreator.decodeAddress(mintAddress);
        byte[] token = programBytes(program);
        validateMintAndOwner(owner, mint, allowProgramOwner);
        return Base58.encode(SolanaProgramAddresses.associatedAddress(owner, token, mint, ASSOCIATED_PROGRAM));
    }

    public String associatedAddress() {
        return Base58.encode(associated);
    }

    /** Wire-format message with one fee payer, no address lookup tables and one idempotent instruction. */
    public byte[] encodeUnsigned() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        boolean v0 = format == SolanaTransfer.Format.V0_STATIC_ACCOUNTS;
        boolean sameOwner = Arrays.equals(payer, owner);
        if (v0) {
            out.write(0x80);
        }
        // Reuse the fee payer when the wallet creates its own ATA.
        SolanaMessageSigning.write(out, new byte[]{1, 0, (byte) (sameOwner ? 4 : 5), (byte) (sameOwner ? 6 : 7)});
        SolanaMessageSigning.write(out, payer);
        SolanaMessageSigning.write(out, associated);
        SolanaMessageSigning.write(out, ASSOCIATED_PROGRAM);
        if (!sameOwner) {
            SolanaMessageSigning.write(out, owner);
        }
        SolanaMessageSigning.write(out, mint);
        SolanaMessageSigning.write(out, SYSTEM_PROGRAM);
        SolanaMessageSigning.write(out, tokenProgram);
        SolanaMessageSigning.write(out, recentBlockhash);

        byte ownerIndex = (byte) (sameOwner ? 0 : 3);
        byte mintIndex = (byte) (sameOwner ? 3 : 4);
        SolanaMessageSigning.write(out, new byte[]{1, 2, 6, 0, 1, ownerIndex, mintIndex,
                (byte) (mintIndex + 1), (byte) (mintIndex + 2), 1, 1});
        if (v0) {
            out.write(0);
        }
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

    private static byte[] programBytes(SolanaTokenTransfer.Program program) {
        return Objects.requireNonNull(program, "program").addressBytes();
    }

    private static void validateMintAndOwner(byte[] owner, byte[] mint, boolean allowProgramOwner) {
        if (isReserved(owner) || isReserved(mint) || Arrays.equals(owner, mint)) {
            throw new IllegalArgumentException("Expected distinct owner and mint accounts, not program addresses");
        }
        if (!allowProgramOwner && !SolanaProgramAddresses.isOnCurve(owner)) {
            throw new IllegalArgumentException("Explicit approval is required for an off-curve Solana owner");
        }
    }

    private static boolean isReserved(byte[] key) {
        return Arrays.equals(key, SYSTEM_PROGRAM) || Arrays.equals(key, ASSOCIATED_PROGRAM)
                || Arrays.equals(key, CLASSIC_TOKEN_PROGRAM) || Arrays.equals(key, TOKEN_2022);
    }
}
