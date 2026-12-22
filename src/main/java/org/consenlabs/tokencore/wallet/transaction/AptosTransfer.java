package org.consenlabs.tokencore.wallet.transaction;

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.consenlabs.tokencore.foundation.utils.ByteUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.AptosAddressCreator;
import org.consenlabs.tokencore.wallet.address.MoveAddressBytes;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;

/** An offline native APT transfer with the original single-key Ed25519 authenticator. */
public final class AptosTransfer {
    private static final byte[] FRAMEWORK = MoveAddressBytes.parse("0x1");
    private static final byte[] RAW_DOMAIN =
            AptosAddressCreator.hash("APTOS::RawTransaction".getBytes(StandardCharsets.US_ASCII));
    private static final byte[] USER_TRANSACTION_DOMAIN = ByteUtil.concat(
            AptosAddressCreator.hash("APTOS::Transaction".getBytes(StandardCharsets.US_ASCII)), new byte[] {0});

    private final byte[] sender;
    private final byte[] recipient;
    private final BigInteger amount;
    private final BigInteger sequence;
    private final BigInteger maxGas;
    private final BigInteger gasUnitPrice;
    private final BigInteger expirationSeconds;
    private final int chainId;

    public AptosTransfer(String sender, String recipient, BigInteger amountOctas, BigInteger sequence,
                         BigInteger maxGas, BigInteger gasUnitPrice, BigInteger expirationSeconds, int chainId) {
        this.sender = MoveAddressBytes.parse(sender);
        this.recipient = MoveAddressBytes.parse(recipient);
        if (Arrays.equals(this.sender, this.recipient)) {
            throw new IllegalArgumentException("Native APT transfer requires a distinct recipient");
        }
        this.amount = BcsOutput.requireU64("APT octas", amountOctas, true);
        this.sequence = BcsOutput.requireU64("sequence", sequence, false);
        this.maxGas = BcsOutput.requireU64("maxGas", maxGas, true);
        this.gasUnitPrice = BcsOutput.requireU64("gasUnitPrice", gasUnitPrice, true);
        this.expirationSeconds = BcsOutput.requireU64("expirationSeconds", expirationSeconds, true);
        if (chainId < 1 || chainId > 255) {
            throw new IllegalArgumentException("Expected a non-zero Aptos u8 chain ID");
        }
        this.chainId = chainId;
    }

    public byte[] encodeUnsigned() {
        byte[] encodedAmount = new BcsOutput().u64(amount).toByteArray();
        return new BcsOutput()
                .fixed(sender).u64(sequence)
                .listLength(2).fixed(FRAMEWORK).identifier("aptos_account").identifier("transfer")
                .listLength(0).listLength(2).vector(recipient).vector(encodedAmount)
                .u64(maxGas).u64(gasUnitPrice).u64(expirationSeconds).u8(chainId)
                .toByteArray();
    }

    /** Returns the base64 BCS SignedTransaction and its hash. */
    public TxSignResult sign(int expectedChainId, byte[] seed) {
        if (chainId != expectedChainId) {
            throw new IllegalArgumentException("Aptos chain ID does not match");
        }
        if (seed == null || seed.length != Ed25519PrivateKeyParameters.KEY_SIZE) {
            throw new IllegalArgumentException("Aptos Ed25519 signing seed must contain 32 bytes");
        }
        Ed25519PrivateKeyParameters key = new Ed25519PrivateKeyParameters(seed, 0);
        byte[] publicKey = key.generatePublicKey().getEncoded();
        byte[] derived = MoveAddressBytes.parse(AptosAddressCreator.fromPublicKey(publicKey));
        if (!MessageDigest.isEqual(sender, derived)) {
            throw new IllegalArgumentException("Aptos key does not match the original single-key address");
        }
        byte[] raw = encodeUnsigned();
        byte[] message = ByteUtil.concat(RAW_DOMAIN, raw);
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, key);
        signer.update(message, 0, message.length);
        byte[] signed = new BcsOutput().fixed(raw).listLength(0).vector(publicKey)
                .vector(signer.generateSignature()).toByteArray();
        return new TxSignResult(Base64.getEncoder().encodeToString(signed),
                NumericUtil.prependHexPrefix(NumericUtil.bytesToHex(
                        AptosAddressCreator.hash(ByteUtil.concat(USER_TRANSACTION_DOMAIN, signed)))));
    }
}
