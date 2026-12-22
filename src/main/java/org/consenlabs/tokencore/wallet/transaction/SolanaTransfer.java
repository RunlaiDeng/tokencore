package org.consenlabs.tokencore.wallet.transaction;

import org.bitcoinj.core.Base58;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.address.SolanaAddressCreator;
import org.consenlabs.tokencore.wallet.model.ChainType;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

/** Builds and signs one native SOL System Program transfer, without RPC or broadcast. */
public final class SolanaTransfer implements TransactionSigner {
    public enum Format { LEGACY, V0_STATIC_ACCOUNTS }

    private static final byte[] SYSTEM_PROGRAM = new byte[32];
    private static final int TRANSFER_INSTRUCTION = 2;
    private final byte[] payer;
    private final byte[] recipient;
    private final byte[] blockhash;
    private final BigInteger lamports;
    private final Format format;

    public SolanaTransfer(String payer, String recipient, BigInteger lamports,
                          String recentBlockhash, Format format) {
        this.payer = SolanaAddressCreator.decodeAddress(payer);
        this.recipient = SolanaAddressCreator.decodeAddress(recipient);
        this.blockhash = SolanaAddressCreator.decodeAddress(recentBlockhash);
        this.format = Objects.requireNonNull(format, "format");
        if (Arrays.equals(this.payer, this.recipient)
                || Arrays.equals(this.payer, SYSTEM_PROGRAM) || Arrays.equals(this.recipient, SYSTEM_PROGRAM)) {
            throw new IllegalArgumentException("SOL transfer requires distinct non-System Program accounts");
        }
        if (lamports == null || lamports.signum() <= 0 || lamports.bitLength() > 64) {
            throw new IllegalArgumentException("SOL amount must be positive and fit uint64 lamports");
        }
        this.lamports = lamports;
    }

    /** The wire-format message without the signature count or signatures. */
    public byte[] encodeUnsigned() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (format == Format.V0_STATIC_ACCOUNTS) {
            out.write(0x80);
        }
        // One writable signer, one writable unsigned recipient, one read-only unsigned program.
        write(out, new byte[] {1, 0, 1, 3});
        write(out, payer);
        write(out, recipient);
        write(out, SYSTEM_PROGRAM);
        write(out, blockhash);
        // One instruction, program account 2, two indexed accounts (payer=0, recipient=1),
        // and 12 bytes of data. Each vector length fits one compact-u16 byte.
        write(out, new byte[] {1, 2, 2, 0, 1, 12, TRANSFER_INSTRUCTION, 0, 0, 0});
        for (int i = 0; i < Long.BYTES; i++) {
            out.write(lamports.shiftRight(Byte.SIZE * i).byteValue() & 0xff);
        }
        if (format == Format.V0_STATIC_ACCOUNTS) {
            out.write(0); // no address lookup tables
        }
        return out.toByteArray();
    }

    /** Returns a base64 serialized transaction and its base58 first-signature transaction ID. */
    public TxSignResult sign(byte[] signerSeed) {
        SolanaAddressCreator.requireSeed(signerSeed);
        Ed25519PrivateKeyParameters signingKey = new Ed25519PrivateKeyParameters(signerSeed, 0);
        if (!MessageDigest.isEqual(payer, signingKey.generatePublicKey().getEncoded())) {
            throw new IllegalArgumentException("Solana signing key does not match the fee payer");
        }
        byte[] message = encodeUnsigned();
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, signingKey);
        signer.update(message, 0, message.length);
        byte[] signature = signer.generateSignature();
        ByteArrayOutputStream out = new ByteArrayOutputStream(1 + signature.length + message.length);
        out.write(1);
        write(out, signature);
        write(out, message);
        return new TxSignResult(Base64.getEncoder().encodeToString(out.toByteArray()), Base58.encode(signature));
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

    private static void write(ByteArrayOutputStream out, byte[] value) {
        out.write(value, 0, value.length);
    }
}
