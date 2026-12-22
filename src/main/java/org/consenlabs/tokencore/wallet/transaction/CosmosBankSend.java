package org.consenlabs.tokencore.wallet.transaction;

import com.google.protobuf.CodedOutputStream;
import org.bitcoinj.core.ECKey;
import org.bitcoinj.core.Sha256Hash;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.ByteUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.CosmosAddressCreator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Objects;

/** Offline Cosmos SDK bank MsgSend using a single standard secp256k1 signer and SIGN_MODE_DIRECT. */
public final class CosmosBankSend {
    private final CosmosAddressCreator addresses;
    private final String sender;
    private final String recipient;
    private final String denom;
    private final String feeDenom;
    private final BigInteger amount;
    private final BigInteger fee;
    private final String chainId;
    private final String memo;
    private final long accountNumber;
    private final long sequence;
    private final long gas;
    private final long timeoutHeight;

    public CosmosBankSend(String prefix, String chainId, String sender, String recipient,
                          String denom, BigInteger amount, String feeDenom, BigInteger fee,
                          BigInteger accountNumber, BigInteger sequence, BigInteger gas,
                          String memo, BigInteger timeoutHeight) {
        this.addresses = new CosmosAddressCreator(prefix);
        addresses.decodeAddress(sender);
        addresses.decodeAddress(recipient);
        this.sender = sender;
        this.recipient = recipient;
        if (chainId == null || !chainId.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,49}")) {
            throw new IllegalArgumentException("Expected an explicit Cosmos consensus chain ID");
        }
        this.chainId = chainId;
        this.denom = validateDenom(denom);
        this.feeDenom = validateDenom(feeDenom);
        this.amount = validateAmount("amount", amount, true);
        this.fee = validateAmount("fee", fee, false);
        this.accountNumber = uint64("accountNumber", accountNumber, false);
        this.sequence = uint64("sequence", sequence, false);
        this.gas = uint64("gas", gas, true);
        this.timeoutHeight = uint64("timeoutHeight", timeoutHeight, false);
        this.memo = Objects.requireNonNull(memo, "memo");
        if (!StandardCharsets.UTF_8.newEncoder().canEncode(memo)
                || memo.getBytes(StandardCharsets.UTF_8).length > 256) {
            throw new IllegalArgumentException("Expected valid UTF-8 memo of at most 256 bytes");
        }
    }

    /** Returns the base64 TxRaw and its uppercase SHA-256 transaction hash. */
    public TxSignResult sign(String expectedChainId, byte[] privateKey) {
        if (!chainId.equals(expectedChainId)) {
            throw new IllegalArgumentException("Cosmos signing chain ID does not match");
        }
        if (privateKey == null || privateKey.length != 32) {
            throw new IllegalArgumentException("Cosmos secp256k1 key must contain 32 bytes");
        }
        ECKey key = ECKey.fromPrivate(privateKey, true);
        byte[] publicKey = key.getPubKey();
        if (!sender.equals(addresses.fromPublicKey(publicKey))) {
            throw new IllegalArgumentException("Cosmos signing key does not match sender");
        }

        byte[] txBody = encodeBody();
        byte[] authInfo = encodeAuth(publicKey);
        byte[] signDoc = proto(output -> {
            output.writeByteArray(1, txBody);
            output.writeByteArray(2, authInfo);
            output.writeString(3, chainId);
            writeUInt64(output, 4, accountNumber);
        });
        ECKey.ECDSASignature signature = key.sign(Sha256Hash.wrap(Hash.sha256(signDoc)));
        byte[] rs = ByteUtil.concat(NumericUtil.bigIntegerToBytesWithZeroPadded(signature.r, 32),
                NumericUtil.bigIntegerToBytesWithZeroPadded(signature.s, 32));
        byte[] txRaw = proto(output -> {
            output.writeByteArray(1, txBody);
            output.writeByteArray(2, authInfo);
            output.writeByteArray(3, rs);
        });
        return new TxSignResult(Base64.getEncoder().encodeToString(txRaw),
                NumericUtil.bytesToHex(Hash.sha256(txRaw)).toUpperCase(java.util.Locale.ROOT));
    }

    private byte[] encodeBody() {
        byte[] send = proto(output -> {
            output.writeString(1, sender);
            output.writeString(2, recipient);
            output.writeByteArray(3, coin(denom, amount));
        });
        return proto(output -> {
            output.writeByteArray(1, any("/cosmos.bank.v1beta1.MsgSend", send));
            if (!memo.isEmpty()) {
                output.writeString(2, memo);
            }
            writeUInt64(output, 3, timeoutHeight);
        });
    }

    private byte[] encodeAuth(byte[] publicKey) {
        byte[] pubKey = any("/cosmos.crypto.secp256k1.PubKey",
                proto(output -> output.writeByteArray(1, publicKey)));
        byte[] modeInfo = proto(output -> output.writeByteArray(1,
                proto(single -> single.writeEnum(1, 1)))); // SIGN_MODE_DIRECT
        byte[] signerInfo = proto(output -> {
            output.writeByteArray(1, pubKey);
            output.writeByteArray(2, modeInfo);
            writeUInt64(output, 3, sequence);
        });
        byte[] feeInfo = proto(output -> {
            if (fee.signum() > 0) {
                output.writeByteArray(1, coin(feeDenom, fee));
            }
            output.writeUInt64(2, gas);
        });
        return proto(output -> {
            output.writeByteArray(1, signerInfo);
            output.writeByteArray(2, feeInfo);
        });
    }

    private static byte[] coin(String denom, BigInteger value) {
        return proto(output -> {
            output.writeString(1, denom);
            output.writeString(2, value.toString());
        });
    }

    private static byte[] any(String type, byte[] value) {
        return proto(output -> {
            output.writeString(1, type);
            output.writeByteArray(2, value);
        });
    }

    private static String validateDenom(String denom) {
        if (denom == null || !denom.matches("[A-Za-z][A-Za-z0-9/:._-]{2,127}")) {
            throw new IllegalArgumentException("Invalid Cosmos bank denomination");
        }
        return denom;
    }

    private static BigInteger validateAmount(String name, BigInteger value, boolean positive) {
        if (value == null || value.signum() < (positive ? 1 : 0) || value.bitLength() > 256) {
            throw new IllegalArgumentException("Invalid Cosmos " + name);
        }
        return value;
    }

    private static long uint64(String name, BigInteger value, boolean positive) {
        if (value == null || value.signum() < (positive ? 1 : 0) || value.bitLength() > 64) {
            throw new IllegalArgumentException("Invalid Cosmos " + name + " (expected uint64)");
        }
        return value.longValue();
    }

    private static void writeUInt64(CodedOutputStream output, int field, long value) throws IOException {
        if (value != 0) {
            output.writeUInt64(field, value);
        }
    }

    private static byte[] proto(ProtoWriter writer) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        CodedOutputStream output = CodedOutputStream.newInstance(bytes);
        try {
            writer.write(output);
            output.flush();
        } catch (IOException e) {
            throw new IllegalStateException("Unable to encode an in-memory Cosmos protobuf", e);
        }
        return bytes.toByteArray();
    }

    @FunctionalInterface
    private interface ProtoWriter {
        void write(CodedOutputStream output) throws IOException;
    }
}
