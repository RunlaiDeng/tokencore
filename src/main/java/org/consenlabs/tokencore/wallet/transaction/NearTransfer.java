package org.consenlabs.tokencore.wallet.transaction;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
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
import org.consenlabs.tokencore.wallet.address.NearAddressCreator;

/** One native NEAR transfer: transaction V0, single transfer action, Borsh, no RPC. */
public final class NearTransfer {
    private static final int SEED_BYTES = 32;
    private static final int PUBLIC_KEY_BYTES = 1952;
    private static final int SIGNATURE_BYTES = 3309;

    private enum Key {
        ED25519("ed25519:", 0, 32),
        ML_DSA_65("ml-dsa-65:", 2, PUBLIC_KEY_BYTES);

        final String prefix;
        final int tag;
        final int bytes;

        Key(String prefix, int tag, int bytes) {
            this.prefix = prefix;
            this.tag = tag;
            this.bytes = bytes;
        }
    }

    private final String sender;
    private final String recipient;
    private final BigInteger nonce;
    private final BigInteger yoctoNear;
    private final byte[] trustedBlockHash;
    private final Key key;
    private final byte[] publicKey;

    /**
     * The caller independently supplies/authorizes the access key, nonce and recent block on
     * the intended network. A NEAR V0 transaction has no standalone chain ID or fee field.
     */
    public NearTransfer(String sender, String recipient, String authorizedPublicKey, BigInteger nonce,
            BigInteger yoctoNear, String recentBlockHash) {
        if (!NearAddressCreator.isValid(sender) || !NearAddressCreator.isValid(recipient)) {
            throw new IllegalArgumentException("Invalid or unsupported NEAR account ID");
        }
        if (authorizedPublicKey == null) {
            throw new IllegalArgumentException("Expected a NEAR access key");
        }
        if (authorizedPublicKey.startsWith(Key.ED25519.prefix)) {
            key = Key.ED25519;
        } else if (authorizedPublicKey.startsWith(Key.ML_DSA_65.prefix)) {
            key = Key.ML_DSA_65;
        } else {
            throw new IllegalArgumentException("Unsupported NEAR access key type");
        }
        publicKey = decode(authorizedPublicKey.substring(key.prefix.length()), key.bytes, "access key");
        if (NearAddressCreator.isImplicit(sender)
                && (key != Key.ED25519 || !sender.equals(NearAddressCreator.fromPublicKey(publicKey)))) {
            throw new IllegalArgumentException("NEAR implicit accounts require their matching Ed25519 key here");
        }
        this.sender = sender;
        this.recipient = recipient;
        this.nonce = positiveUInt(nonce, 64, "nonce");
        this.yoctoNear = positiveUInt(yoctoNear, 128, "amount");
        trustedBlockHash = decode(recentBlockHash, 32, "recent block hash");
        if (Arrays.equals(trustedBlockHash, new byte[32])) {
            throw new IllegalArgumentException("NEAR recent block hash cannot be zero");
        }
    }

    /** Reproduces the textual public key used when authorizing Ed25519 access-key signing. */
    public static String ed25519AccessKey(byte[] seed) {
        requireSeed(seed);
        Ed25519PrivateKeyParameters key = new Ed25519PrivateKeyParameters(seed, 0);
        return Key.ED25519.prefix + Base58.encode(key.generatePublicKey().getEncoded());
    }

    /** Reproduces a full NEP-645 ML-DSA-65 public key, not the trie hash returned by some RPC methods. */
    public static String mldsa65AccessKey(byte[] seed) {
        requireSeed(seed);
        byte[] copy = seed.clone();
        MLDSAPrivateKeyParameters key = null;
        try {
            key = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, copy);
            return Key.ML_DSA_65.prefix + Base58.encode(key.getPublicKey());
        } finally {
            if (key != null) key.destroy();
            Arrays.fill(copy, (byte) 0);
        }
    }

    public Signed signEd25519(byte[] seed) {
        requireSeed(seed);
        if (key != Key.ED25519) {
            throw new IllegalArgumentException("Not a NEAR Ed25519 transfer");
        }
        Ed25519PrivateKeyParameters privateKey = new Ed25519PrivateKeyParameters(seed, 0);
        requireSigner(privateKey.generatePublicKey().getEncoded());
        byte[] transaction = unsignedTransaction();
        byte[] digest = Hash.sha256(transaction);
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, privateKey);
        signer.update(digest, 0, digest.length);
        return signed(transaction, digest, signer.generateSignature());
    }

    /** Opt-in, only when the intended network and named account have a supported ML-DSA-65 key. */
    public Signed signMldsa65(byte[] seed) {
        requireSeed(seed);
        if (key != Key.ML_DSA_65) {
            throw new IllegalArgumentException("Not a NEAR ML-DSA-65 transfer");
        }
        byte[] copy = seed.clone();
        MLDSAPrivateKeyParameters privateKey = null;
        try {
            privateKey = new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, copy);
            requireSigner(privateKey.getPublicKey());
            byte[] transaction = unsignedTransaction();
            byte[] digest = Hash.sha256(transaction);
            MLDSASigner signer = new MLDSASigner();
            signer.init(true, new ParametersWithRandom(privateKey, new SecureRandom()));
            signer.update(digest, 0, digest.length);
            return signed(transaction, digest, signer.generateSignature());
        } catch (CryptoException error) {
            throw new IllegalStateException("NEAR ML-DSA-65 signing failed", error);
        } finally {
            if (privateKey != null) privateKey.destroy();
            Arrays.fill(copy, (byte) 0);
        }
    }

    /** Checks the fixed-size raw FIPS signature over this exact transaction, for interoperability. */
    public boolean verifyMldsa65(byte[] signature) {
        if (key != Key.ML_DSA_65 || signature == null || signature.length != SIGNATURE_BYTES) {
            return false;
        }
        MLDSASigner signer = new MLDSASigner();
        signer.init(false, new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey));
        byte[] digest = Hash.sha256(unsignedTransaction());
        signer.update(digest, 0, digest.length);
        return signer.verifySignature(signature);
    }

    public byte[] unsignedTransaction() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeString(out, sender);
        out.write(key.tag);
        write(out, publicKey);
        writeUInt(out, nonce, 8);
        writeString(out, recipient);
        write(out, trustedBlockHash);
        writeUInt(out, BigInteger.ONE, 4);
        out.write(3); // Action::Transfer
        writeUInt(out, yoctoNear, 16);
        return out.toByteArray();
    }

    private Signed signed(byte[] transaction, byte[] digest, byte[] signature) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        write(out, transaction);
        out.write(key.tag);
        write(out, signature);
        return new Signed(Base64.getEncoder().encodeToString(out.toByteArray()), Base58.encode(digest));
    }

    private void requireSigner(byte[] derived) {
        if (!MessageDigest.isEqual(derived, publicKey)) {
            throw new IllegalArgumentException("NEAR seed does not match the authorized access key");
        }
    }

    private static byte[] decode(String value, int size, String name) {
        if (value == null || value.isEmpty() || value.length() > (size * 138 / 100 + 1)) {
            throw new IllegalArgumentException("Invalid NEAR " + name);
        }
        byte[] bytes = Base58.decode(value);
        if (bytes.length != size || !Base58.encode(bytes).equals(value)) {
            throw new IllegalArgumentException("Invalid NEAR " + name);
        }
        return bytes;
    }

    private static BigInteger positiveUInt(BigInteger value, int bits, String name) {
        if (value == null || value.signum() <= 0 || value.bitLength() > bits) {
            throw new IllegalArgumentException("Invalid NEAR " + name);
        }
        return value;
    }

    private static void requireSeed(byte[] seed) {
        if (seed == null || seed.length != SEED_BYTES) {
            throw new IllegalArgumentException("Expected a raw 32-byte signing seed");
        }
    }

    private static void writeUInt(ByteArrayOutputStream out, BigInteger value, int bytes) {
        for (int i = 0; i < bytes; i++) out.write(value.shiftRight(i * 8).intValue() & 255);
    }

    private static void writeString(ByteArrayOutputStream out, String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        writeUInt(out, BigInteger.valueOf(bytes.length), 4);
        write(out, bytes);
    }

    private static void write(ByteArrayOutputStream out, byte[] value) {
        out.write(value, 0, value.length);
    }

    public static final class Signed {
        private final String transactionBase64;
        private final String transactionHash;

        private Signed(String transactionBase64, String transactionHash) {
            this.transactionBase64 = transactionBase64;
            this.transactionHash = transactionHash;
        }

        public String getTransactionBase64() { return transactionBase64; }
        public String getTransactionHash() { return transactionHash; }
    }
}
