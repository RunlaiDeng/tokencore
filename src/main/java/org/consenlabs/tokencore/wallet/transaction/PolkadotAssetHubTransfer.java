package org.consenlabs.tokencore.wallet.transaction;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.PolkadotSs58AddressCreator;

/** Offline DOT keep-alive payment using one explicitly pinned Polkadot Asset Hub runtime. */
public final class PolkadotAssetHubTransfer {
    public static final String SPEC_NAME = "statemint";
    public static final long SPEC_VERSION = 2_007_002;
    public static final long TRANSACTION_VERSION = 15;
    public static final String GENESIS_HASH = "0x68d56f15f85d3136970ec16946040bc1752654e906147f7e43e9d539d7c3de2f";
    public static final String METADATA_HASH = "0xd7c692b68b7c6955535d058340e0701886812120325d253ffcc0dcb78320345d";
    private static final byte[] GENESIS_BYTES = NumericUtil.hexToBytes(GENESIS_HASH);
    private static final byte[] METADATA_BYTES = NumericUtil.hexToBytes(METADATA_HASH);
    private static final int PERIOD = 64;
    private static final long MAX_U32 = 0xffff_ffffL;

    private final byte[] sender;
    private final byte[] receiver;
    private final byte[] checkpoint;
    private final long height;
    private final long nonce;
    private final BigInteger amount;
    private final BigInteger nativeTip;

    /**
     * Runtime pin and checkpoint must be independently obtained/verified for the intended
     * chain. This supports a 64-block mortal extrinsic, AccountId32 receivers, and DOT fees.
     */
    public PolkadotAssetHubTransfer(RuntimePin pin, String sender, String recipient,
            BigInteger planck, long nonce, BigInteger nativeTip, long checkpointHeight, String checkpointHash) {
        Objects.requireNonNull(pin, "verified runtime pin");
        this.sender = PolkadotSs58AddressCreator.decode(sender);
        this.receiver = PolkadotSs58AddressCreator.decode(recipient);
        checkpoint = decodeHash("checkpoint", checkpointHash);
        if (Arrays.equals(checkpoint, GENESIS_BYTES) || Arrays.equals(checkpoint, new byte[32])
                || Arrays.equals(this.sender, this.receiver) || Arrays.equals(this.receiver, new byte[32])) {
            throw new IllegalArgumentException("Invalid checkpoint or destination for a mortal DOT payment");
        }
        if (checkpointHeight <= 0 || checkpointHeight > MAX_U32 - PERIOD || nonce < 0 || nonce > MAX_U32) {
            throw new IllegalArgumentException("Invalid Polkadot checkpoint height or nonce");
        }
        this.height = checkpointHeight;
        this.nonce = nonce;
        this.amount = requireU128("amount", planck, true);
        this.nativeTip = requireU128("native tip", nativeTip, false);
    }

    /** First block at which this 64-block mortal extrinsic is no longer valid. */
    public long getExpiryBlock() { return height + PERIOD; }

    /** SCALE Balances.transfer_keep_alive with MultiAddress::Id and Compact&lt;u128&gt;. */
    public byte[] encodeCall() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(10); // Balances pallet, exact in the pinned metadata
        out.write(3);  // transfer_keep_alive call
        out.write(0);  // AccountId32 MultiAddress::Id
        write(out, receiver);
        compact(out, amount);
        return out.toByteArray();
    }

    /** Full bytes for V4 SignedPayload before the standard over-256-byte hash rule. */
    public byte[] encodeSigningPayload() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        write(out, encodeCall());
        write(out, extras());
        unsigned(out, BigInteger.valueOf(SPEC_VERSION), 4);
        unsigned(out, BigInteger.valueOf(TRANSACTION_VERSION), 4);
        write(out, GENESIS_BYTES);
        write(out, checkpoint);
        out.write(1); // CheckMetadataHash implicit Option::Some
        write(out, METADATA_BYTES);
        return out.toByteArray();
    }

    public TxSignResult sign(byte[] seed) {
        if (seed == null || seed.length != 32) {
            throw new IllegalArgumentException("Expected a raw 32-byte Ed25519 seed");
        }
        Ed25519PrivateKeyParameters key = new Ed25519PrivateKeyParameters(seed, 0);
        if (!MessageDigest.isEqual(key.generatePublicKey().getEncoded(), sender)) {
            throw new IllegalArgumentException("Polkadot seed does not match the sender");
        }
        byte[] payload = encodeSigningPayload();
        byte[] signBytes = payload.length > 256 ? Hash.blake2b(payload, 256) : payload;
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, key);
        signer.update(signBytes, 0, signBytes.length);

        ByteArrayOutputStream body = new ByteArrayOutputStream();
        body.write(0x84); // signed V4 extrinsic
        body.write(0); // MultiAddress::Id
        write(body, sender);
        body.write(0); // MultiSignature::Ed25519
        write(body, signer.generateSignature());
        write(body, extras());
        write(body, encodeCall());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        compact(out, BigInteger.valueOf(body.size()));
        write(out, body.toByteArray());
        byte[] extrinsic = out.toByteArray();
        return new TxSignResult("0x" + NumericUtil.bytesToHex(extrinsic),
                "0x" + NumericUtil.bytesToHex(Hash.blake2b(extrinsic, 256)));
    }

    private byte[] extras() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int era = 5 | (((int) (height & (PERIOD - 1))) << 4); // SCALE Era, period 64, quantize factor 1
        unsigned(out, BigInteger.valueOf(era), 2);
        compact(out, BigInteger.valueOf(nonce));
        compact(out, nativeTip);
        out.write(0); // ChargeAssetTxPayment asset_id Option::None, pay in DOT
        out.write(1); // CheckMetadataHash enabled (never allow disabling the check)
        // AuthorizeCall, CheckNonZeroSender, CheckSpecVersion, CheckTxVersion, CheckGenesis,
        // CheckWeight, PrevalidateAttests, EthSetOrigin, StorageWeightReclaim have unit extras.
        return out.toByteArray();
    }

    private static void compact(ByteArrayOutputStream out, BigInteger number) {
        int bits = number.bitLength();
        if (bits <= 6) {
            out.write(number.intValue() << 2);
        } else if (bits <= 14) {
            unsigned(out, number.shiftLeft(2).or(BigInteger.ONE), 2);
        } else if (bits <= 30) {
            unsigned(out, number.shiftLeft(2).or(BigInteger.valueOf(2)), 4);
        } else {
            int width = (bits + 7) / 8;
            out.write(((width - 4) << 2) | 3);
            unsigned(out, number, width);
        }
    }

    private static void unsigned(ByteArrayOutputStream out, BigInteger number, int bytes) {
        for (int i = 0; i < bytes; i++) out.write(number.shiftRight(8 * i).intValue() & 255);
    }

    private static void write(ByteArrayOutputStream out, byte[] bytes) {
        out.write(bytes, 0, bytes.length);
    }

    private static BigInteger requireU128(String field, BigInteger value, boolean positive) {
        if (value == null || value.signum() < (positive ? 1 : 0) || value.bitLength() > 128) {
            throw new IllegalArgumentException("Invalid Polkadot " + field);
        }
        return value;
    }

    private static byte[] decodeHash(String field, String value) {
        if (value == null || !value.matches("0x[a-fA-F0-9]{64}")) {
            throw new IllegalArgumentException("Invalid Polkadot " + field + " hash");
        }
        return NumericUtil.hexToBytes(value);
    }

    public static final class RuntimePin {
        private RuntimePin() {}

        /**
         * Checks independently observed runtime identity and RFC78 metadata digest against
         * the pinned Asset Hub profile. No network lookup is performed by this library.
         */
        public static RuntimePin verifyObserved(String specName, long specVersion, long transactionVersion,
                String genesisHash, String metadataHash) {
            if (!SPEC_NAME.equals(specName) || SPEC_VERSION != specVersion || TRANSACTION_VERSION != transactionVersion
                    || !MessageDigest.isEqual(GENESIS_BYTES, decodeHash("genesis", genesisHash))
                    || !MessageDigest.isEqual(METADATA_BYTES, decodeHash("metadata", metadataHash))) {
                throw new IllegalArgumentException("Unsupported Polkadot Asset Hub runtime profile");
            }
            return new RuntimePin();
        }
    }
}
