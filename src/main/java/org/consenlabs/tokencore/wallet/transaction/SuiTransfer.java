package org.consenlabs.tokencore.wallet.transaction;

import org.bitcoinj.core.Base58;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.ByteUtil;
import org.consenlabs.tokencore.wallet.address.MoveAddressBytes;
import org.consenlabs.tokencore.wallet.address.SuiAddressCreator;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;

/** Builds one version-1 Sui native SUI transfer using a single explicit gas coin and epoch expiry. */
public final class SuiTransfer {
    private static final byte[] TRANSACTION_INTENT = {0, 0, 0};
    private static final byte[] TRANSACTION_DATA_DOMAIN = "TransactionData::".getBytes(StandardCharsets.US_ASCII);
    private static final int ML_DSA_SIGNATURE_BYTES = 3309;
    private static final int ML_DSA_SUI_SIGNATURE_BYTES =
            1 + ML_DSA_SIGNATURE_BYTES + SuiAddressCreator.ML_DSA_65_PUBLIC_KEY_BYTES;

    private final byte[] sender;
    private final byte[] recipient;
    private final BigInteger amount;
    private final byte[] gasObject;
    private final BigInteger gasObjectVersion;
    private final byte[] gasObjectDigest;
    private final BigInteger gasPrice;
    private final BigInteger gasBudget;
    private final BigInteger expiryEpoch;

    public SuiTransfer(String sender, String recipient, BigInteger mist,
                       String gasObjectId, BigInteger gasObjectVersion, String gasObjectDigestBase58,
                       BigInteger gasPrice, BigInteger gasBudget, BigInteger expiryEpoch) {
        this.sender = MoveAddressBytes.parse(sender);
        this.recipient = MoveAddressBytes.parse(recipient);
        if (Arrays.equals(this.sender, this.recipient)) {
            throw new IllegalArgumentException("Native SUI transfer requires a distinct recipient");
        }
        this.amount = BcsOutput.requireU64("SUI mist", mist, true);
        this.gasObject = MoveAddressBytes.parse(gasObjectId);
        this.gasObjectVersion = BcsOutput.requireU64("gas object version", gasObjectVersion, true);
        if (gasObjectDigestBase58 == null || gasObjectDigestBase58.length() < 32
                || gasObjectDigestBase58.length() > 44) {
            throw new IllegalArgumentException("Invalid Sui gas object digest");
        }
        this.gasObjectDigest = Base58.decode(gasObjectDigestBase58);
        if (gasObjectDigest.length != 32 || !Base58.encode(gasObjectDigest).equals(gasObjectDigestBase58)) {
            throw new IllegalArgumentException("Expected canonical 32-byte Sui gas object digest");
        }
        this.gasPrice = BcsOutput.requireU64("gasPrice", gasPrice, true);
        this.gasBudget = BcsOutput.requireU64("gasBudget", gasBudget, true);
        this.expiryEpoch = BcsOutput.requireU64("expiry epoch", expiryEpoch, true);
    }

    public byte[] encodeUnsigned() {
        byte[] amountBytes = new BcsOutput().u64(amount).toByteArray();
        BcsOutput out = new BcsOutput();
        return out.listLength(0).listLength(0) // TransactionData::V1 / TransactionKind::ProgrammableTransaction
                .listLength(2).listLength(0).vector(amountBytes).listLength(0).vector(recipient) // Pure inputs
                .listLength(2) // command count
                .listLength(2).listLength(0).listLength(1).listLength(1).u16(0) // SplitCoins(GasCoin, Input(0))
                .listLength(1).listLength(1).listLength(3).u16(0).u16(0).listLength(1).u16(1)
                // TransferObjects([NestedResult(0, 0)], Input(1))
                .fixed(sender)
                .listLength(1).fixed(gasObject).u64(gasObjectVersion).vector(gasObjectDigest)
                .fixed(sender).u64(gasPrice).u64(gasBudget)
                .listLength(1).u64(expiryEpoch) // Epoch expiration
                .toByteArray();
    }

    /** Default Sui signing path; no client or signature scheme negotiation. */
    public Signed signEd25519(byte[] seed) {
        SuiAddressCreator.requireSeed(seed);
        Ed25519PrivateKeyParameters key = new Ed25519PrivateKeyParameters(seed, 0);
        byte[] publicKey = key.generatePublicKey().getEncoded();
        requireSender(SuiAddressCreator.ED25519_FLAG, publicKey);
        byte[] transaction = encodeUnsigned();
        byte[] digest = intentDigest(transaction);
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, key);
        signer.update(digest, 0, digest.length);
        return signed(transaction, SuiAddressCreator.ED25519_FLAG, publicKey, signer.generateSignature());
    }

    /** Explicit Sui ML-DSA-65 signing with a dedicated seed; never reuse it for other domains. */
    public Signed signMldsa65(byte[] suiOnlySeed) {
        SuiAddressCreator.requireSeed(suiOnlySeed);
        byte[] workingSeed = suiOnlySeed.clone();
        MLDSAPrivateKeyParameters key = null;
        try {
            key = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, workingSeed);
            byte[] publicKey = key.getPublicKey();
            requireSender(SuiAddressCreator.ML_DSA_65_FLAG, publicKey);
            byte[] transaction = encodeUnsigned();
            byte[] digest = intentDigest(transaction);
            MLDSASigner signer = new MLDSASigner();
            signer.init(true, new ParametersWithRandom(key));
            signer.update(digest, 0, digest.length);
            return signed(transaction, SuiAddressCreator.ML_DSA_65_FLAG, publicKey, signer.generateSignature());
        } catch (CryptoException e) {
            throw new IllegalStateException("Sui ML-DSA-65 signing failed", e);
        } finally {
            if (key != null) {
                key.destroy();
            }
            Arrays.fill(workingSeed, (byte) 0);
        }
    }

    /** Verifies a serialized native ML-DSA-65 signature against this exact intent and payer. */
    public boolean verifyMldsa65(String base64Signature) {
        int expectedBase64Length = ((ML_DSA_SUI_SIGNATURE_BYTES + 2) / 3) * 4;
        if (base64Signature == null || base64Signature.length() != expectedBase64Length) {
            return false;
        }
        try {
            byte[] serialized = Base64.getDecoder().decode(base64Signature);
            if (serialized.length != ML_DSA_SUI_SIGNATURE_BYTES || serialized[0] != SuiAddressCreator.ML_DSA_65_FLAG) {
                return false;
            }
            byte[] signature = Arrays.copyOfRange(serialized, 1, 1 + ML_DSA_SIGNATURE_BYTES);
            byte[] publicKey = Arrays.copyOfRange(serialized, 1 + ML_DSA_SIGNATURE_BYTES, serialized.length);
            requireSender(SuiAddressCreator.ML_DSA_65_FLAG, publicKey);
            MLDSASigner verifier = new MLDSASigner();
            verifier.init(false, new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey));
            byte[] digest = intentDigest(encodeUnsigned());
            verifier.update(digest, 0, digest.length);
            return verifier.verifySignature(signature);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private void requireSender(int flag, byte[] publicKey) {
        byte[] actual = MoveAddressBytes.parse(SuiAddressCreator.fromPublicKey(flag, publicKey));
        if (!MessageDigest.isEqual(sender, actual)) {
            throw new IllegalArgumentException("Sui signing key does not match the sender and gas owner");
        }
    }

    private static byte[] intentDigest(byte[] transaction) {
        return Hash.blake2b(ByteUtil.concat(TRANSACTION_INTENT, transaction), 256);
    }

    private static Signed signed(byte[] transaction, int flag, byte[] publicKey, byte[] signature) {
        byte[] serializedSignature = ByteUtil.concat(new byte[] {(byte) flag}, ByteUtil.concat(signature, publicKey));
        return new Signed(Base64.getEncoder().encodeToString(transaction),
                Base64.getEncoder().encodeToString(serializedSignature),
                Base58.encode(Hash.blake2b(ByteUtil.concat(TRANSACTION_DATA_DOMAIN, transaction), 256)));
    }

    public static final class Signed {
        private final String transactionBase64;
        private final String signatureBase64;
        private final String digest;

        private Signed(String transactionBase64, String signatureBase64, String digest) {
            this.transactionBase64 = transactionBase64;
            this.signatureBase64 = signatureBase64;
            this.digest = digest;
        }

        public String getTransactionBase64() {
            return transactionBase64;
        }

        public String getSignatureBase64() {
            return signatureBase64;
        }

        public String getDigest() {
            return digest;
        }
    }
}
