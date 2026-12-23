package org.consenlabs.tokencore.wallet.transaction;

import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.consenlabs.tokencore.foundation.utils.ByteUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.AptosAddressCreator;
import org.consenlabs.tokencore.wallet.address.MoveAddressBytes;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * Native APT transfer for the explicit AIP-137 SLH-DSA-SHA2-128s original SingleKey account.
 * No network, key rotation, account creation, multisig or arbitrary payload signing.
 */
public final class AptosSlhDsa128sTransfer {
    public static final int SEED_BYTES = 48;
    public static final int PUBLIC_KEY_BYTES = 32;
    public static final int SIGNATURE_BYTES = 7856;
    private static final int ANY_PUBLIC_KEY = 5;
    private static final int ANY_SIGNATURE = 4;
    private static final int SINGLE_KEY_SCHEME = 2;

    private static final byte[] RAW_DOMAIN =
            AptosAddressCreator.hash("APTOS::RawTransaction".getBytes(StandardCharsets.US_ASCII));
    private static final byte[] USER_TRANSACTION_DOMAIN = ByteUtil.concat(
            AptosAddressCreator.hash("APTOS::Transaction".getBytes(StandardCharsets.US_ASCII)), new byte[]{0});

    private final AptosTransfer rawTransfer;
    private final byte[] sender;
    private final int chainId;

    public AptosSlhDsa128sTransfer(String sender, String recipient, BigInteger amountOctas,
                                  BigInteger sequence, BigInteger maxGas, BigInteger gasUnitPrice,
                                  BigInteger expirationSeconds, int chainId) {
        rawTransfer = new AptosTransfer(sender, recipient, amountOctas, sequence,
                maxGas, gasUnitPrice, expirationSeconds, chainId);
        this.sender = MoveAddressBytes.parse(sender);
        this.chainId = chainId;
    }

    /** Raw public key is PK.seed || PK.root, exactly 32 bytes. */
    public static byte[] publicKeyFromSeed(byte[] seed) {
        SLHDSAPrivateKeyParameters key = expand(seed);
        try {
            return key.getEncodedPublicKey();
        } finally {
            key.destroy();
        }
    }

    /** Authentication address for the original, unrotated generalized SingleKey scheme. */
    public static String addressFromPublicKey(byte[] publicKey) {
        if (publicKey == null || publicKey.length != PUBLIC_KEY_BYTES) {
            throw new IllegalArgumentException("Aptos SLH-DSA-SHA2-128s public key must contain 32 bytes");
        }
        byte[] authKey = new BcsOutput().listLength(ANY_PUBLIC_KEY).vector(publicKey)
                .u8(SINGLE_KEY_SCHEME).toByteArray();
        return MoveAddressBytes.format(AptosAddressCreator.hash(authKey));
    }

    public static String addressFromSeed(byte[] seed) {
        return addressFromPublicKey(publicKeyFromSeed(seed));
    }

    /** Same bounded native transfer RawTransaction schema as the legacy Ed25519 builder. */
    public byte[] encodeUnsigned() {
        return rawTransfer.encodeUnsigned();
    }

    /**
     * Returns base64 SignedTransaction and user transaction hash, not a submission
     * receipt. Caller must check current network activation, state and original
     * SingleKey authentication before signing or distributing the returned bytes.
     * The supplied seed is not modified; the caller should clear it after use.
     */
    public TxSignResult sign(int expectedChainId, byte[] seed) {
        if (chainId != expectedChainId) {
            throw new IllegalArgumentException("Aptos chain ID does not match");
        }
        SLHDSAPrivateKeyParameters key = expand(seed);
        try {
            byte[] publicKey = key.getEncodedPublicKey();
            if (!matchesSender(publicKey)) {
                throw new IllegalArgumentException("SLH-DSA key does not match the original SingleKey address");
            }
            byte[] raw = encodeUnsigned();
            // Pure FIPS 205, empty context, deterministic optional randomizer
            // PK.seed (the official Aptos SDK single-account signing contract).
            SLHDSASigner signer = new SLHDSASigner();
            signer.init(true, key);
            byte[] signature = signer.generateSignature(ByteUtil.concat(RAW_DOMAIN, raw));
            if (signature.length != SIGNATURE_BYTES) {
                throw new IllegalStateException("Unexpected SLH-DSA signature size");
            }
            byte[] signed = new BcsOutput().fixed(raw)
                    .listLength(4) // TransactionAuthenticator::SingleSender
                    .listLength(SINGLE_KEY_SCHEME) // AccountAuthenticator::SingleKey
                    .listLength(ANY_PUBLIC_KEY).vector(publicKey)
                    .listLength(ANY_SIGNATURE).vector(signature).toByteArray();
            return new TxSignResult(Base64.getEncoder().encodeToString(signed),
                    NumericUtil.prependHexPrefix(NumericUtil.bytesToHex(
                            AptosAddressCreator.hash(ByteUtil.concat(USER_TRANSACTION_DOMAIN, signed)))));
        } finally {
            key.destroy();
        }
    }

    /** Verifies a raw FIPS 205 signature over this exact transfer, signer and chain. */
    public boolean verifySignature(int expectedChainId, byte[] publicKey, byte[] signature) {
        if (chainId != expectedChainId || publicKey == null || publicKey.length != PUBLIC_KEY_BYTES
                || signature == null || signature.length != SIGNATURE_BYTES || !matchesSender(publicKey)) {
            return false;
        }
        SLHDSASigner verifier = new SLHDSASigner();
        verifier.init(false, new SLHDSAPublicKeyParameters(SLHDSAParameters.sha2_128s, publicKey));
        return verifier.verifySignature(ByteUtil.concat(RAW_DOMAIN, encodeUnsigned()), signature);
    }

    private boolean matchesSender(byte[] publicKey) {
        return MessageDigest.isEqual(sender, MoveAddressBytes.parse(addressFromPublicKey(publicKey)));
    }

    private static SLHDSAPrivateKeyParameters expand(byte[] seed) {
        if (seed == null || seed.length != SEED_BYTES) {
            throw new IllegalArgumentException("Aptos SLH-DSA-SHA2-128s signing seed must contain 48 bytes");
        }
        byte[] skSeed = Arrays.copyOfRange(seed, 0, 16);
        byte[] skPrf = Arrays.copyOfRange(seed, 16, 32);
        byte[] pkSeed = Arrays.copyOfRange(seed, 32, 48);
        try {
            SLHDSAKeyPairGenerator generator = new SLHDSAKeyPairGenerator();
            generator.init(new SLHDSAKeyGenerationParameters(new SecureRandom(), SLHDSAParameters.sha2_128s));
            return (SLHDSAPrivateKeyParameters) generator.internalGenerateKeyPair(skSeed, skPrf, pkSeed).getPrivate();
        } finally {
            Arrays.fill(skSeed, (byte) 0);
            Arrays.fill(skPrf, (byte) 0);
            Arrays.fill(pkSeed, (byte) 0);
        }
    }
}
