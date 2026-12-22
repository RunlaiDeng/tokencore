package org.consenlabs.tokencore.wallet.transaction;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import static org.consenlabs.tokencore.wallet.transaction.PolkadotAssetHubTransfer.SPEC_VERSION;
import static org.consenlabs.tokencore.wallet.transaction.PolkadotAssetHubTransfer.TRANSACTION_VERSION;

/** Internal fixed-profile envelope. Only audited call builders may use it. */
final class PolkadotAssetHubV4 {
    private static final byte[] GENESIS_BYTES = NumericUtil.hexToBytes(PolkadotAssetHubTransfer.GENESIS_HASH);
    private static final byte[] METADATA_BYTES = NumericUtil.hexToBytes(PolkadotAssetHubTransfer.METADATA_HASH);
    private static final int PERIOD = 64;
    private static final long MAX_U32 = 0xffff_ffffL;

    private final byte[] sender;
    private final byte[] checkpoint;
    private final long height;
    private final long nonce;
    private final BigInteger nativeTip;

    PolkadotAssetHubV4(byte[] sender, long nonce, BigInteger nativeTip, long height, String checkpointHash) {
        this.sender = sender.clone();
        checkpoint = decodeHash("checkpoint", checkpointHash);
        if (Arrays.equals(checkpoint, GENESIS_BYTES) || Arrays.equals(checkpoint, new byte[32])) {
            throw new IllegalArgumentException("Invalid checkpoint for a mortal Asset Hub extrinsic");
        }
        if (height <= 0 || height > MAX_U32 - PERIOD || nonce < 0 || nonce > MAX_U32) {
            throw new IllegalArgumentException("Invalid Polkadot checkpoint height or nonce");
        }
        this.height = height;
        this.nonce = nonce;
        this.nativeTip = requireU128("native tip", nativeTip, false);
    }

    long expiryBlock() { return height + PERIOD; }

    /** Full bytes for V4 SignedPayload before the standard over-256-byte hash rule. */
    byte[] encodeSigningPayload(byte[] call) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        write(out, call);
        write(out, extras());
        unsigned(out, BigInteger.valueOf(SPEC_VERSION), 4);
        unsigned(out, BigInteger.valueOf(TRANSACTION_VERSION), 4);
        write(out, GENESIS_BYTES);
        write(out, checkpoint);
        out.write(1); // CheckMetadataHash implicit Option::Some
        write(out, METADATA_BYTES);
        return out.toByteArray();
    }

    TxSignResult sign(byte[] call, byte[] seed) {
        if (seed == null || seed.length != 32) {
            throw new IllegalArgumentException("Expected a raw 32-byte Ed25519 seed");
        }
        Ed25519PrivateKeyParameters key = new Ed25519PrivateKeyParameters(seed, 0);
        if (!MessageDigest.isEqual(key.generatePublicKey().getEncoded(), sender)) {
            throw new IllegalArgumentException("Polkadot seed does not match the sender");
        }
        byte[] payload = encodeSigningPayload(call);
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
        write(body, call);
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

    static void compact(ByteArrayOutputStream out, BigInteger number) {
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

    static void unsigned(ByteArrayOutputStream out, BigInteger number, int bytes) {
        for (int i = 0; i < bytes; i++) out.write(number.shiftRight(8 * i).intValue() & 255);
    }

    static void write(ByteArrayOutputStream out, byte[] bytes) {
        out.write(bytes, 0, bytes.length);
    }

    static BigInteger requireU128(String field, BigInteger value, boolean positive) {
        if (value == null || value.signum() < (positive ? 1 : 0) || value.bitLength() > 128) {
            throw new IllegalArgumentException("Invalid Polkadot " + field);
        }
        return value;
    }

    static byte[] decodeHash(String field, String value) {
        if (value == null || !value.matches("0x[a-fA-F0-9]{64}")) {
            throw new IllegalArgumentException("Invalid Polkadot " + field + " hash");
        }
        return NumericUtil.hexToBytes(value);
    }

}
