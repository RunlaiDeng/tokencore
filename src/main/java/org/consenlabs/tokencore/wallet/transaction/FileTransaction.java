package org.consenlabs.tokencore.wallet.transaction;

import co.nstant.in.cbor.CborBuilder;
import co.nstant.in.cbor.CborEncoder;
import co.nstant.in.cbor.CborException;
import com.google.common.io.BaseEncoding;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.ByteUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.address.FilecoinAddressCreator;
import org.consenlabs.tokencore.wallet.address.FilecoinEvmAddress;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.TokenException;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;

/**
 * Offline version-0 secp256k1 Filecoin payment, including explicit FEVM-recipient value sends.
 * Amounts and gas prices are in attoFIL, with native Filecoin gas units.
 */
public class FileTransaction implements TransactionSigner {
    // CIDv1, dag-cbor, blake2b-256 multihash code, 32-byte digest length.
    private static final byte[] CID_PREFIX = {0x01, 0x71, (byte) 0xa0, (byte) 0xe4, 0x02, 0x20};
    // Lotus-compatible maximum serialized BigInt byte string, including the sign byte.
    private static final int TOKEN_AMOUNT_MAX_BYTES = 128;
    // FIP-0054: native method-0 sends to EVM smart contracts bypass contract logic.
    public static final long INVOKE_EVM = 3844450837L;

    private final String from;
    private final String to;
    private final byte[] source;
    private final byte[] destination;
    private final BigInteger amount;
    private final long nonce;
    private final long gasLimit;
    private final BigInteger gasFeeCap;
    private final BigInteger gasPremium;
    private final long method;

    /**
     * Retained for source compatibility. Set nonce and gas terms explicitly with the full constructor
     * or {@link #withGas(long, long, BigInteger, BigInteger)} before signing.
     */
    @Deprecated
    public FileTransaction(String from, String to, long amount) {
        this(from, to, BigInteger.valueOf(amount), 0, 0, null, null, false, 0);
    }

    public FileTransaction(String from, String to, BigInteger amount,
                           long nonce, long gasLimit, BigInteger gasFeeCap, BigInteger gasPremium) {
        this(from, to, amount, nonce, gasLimit, gasFeeCap, gasPremium, true, 0);
    }

    private FileTransaction(String from, String to, BigInteger amount,
                            long nonce, long gasLimit, BigInteger gasFeeCap, BigInteger gasPremium,
                            boolean complete, long method) {
        if (amount == null || amount.signum() < 0) {
            throw new TokenException(Messages.AMOUNT_LESS_THAN_MINIMUM);
        }
        this.from = from;
        this.to = to;
        this.amount = validateAmount("amount", amount);
        this.source = FilecoinAddressCreator.decodeProtocolOne(from);
        this.method = method;
        if (method == INVOKE_EVM) {
            if (amount.signum() <= 0) {
                throw new IllegalArgumentException("Filecoin EVM value payment must be positive");
            }
            FilecoinEvmAddress.Network network = from.charAt(0) == 'f' ?
                    FilecoinEvmAddress.Network.MAINNET : FilecoinEvmAddress.Network.TEST_NETWORK;
            this.destination = FilecoinEvmAddress.fromFilecoinAddress(network, to).toBytes();
        } else {
            // No actor ID, arbitrary actor or EVM address can enter the bare-send path.
            this.destination = to != null && (to.startsWith("f3") || to.startsWith("t3"))
                    ? FilecoinAddressCreator.decodeProtocolThree(to) : FilecoinAddressCreator.decodeProtocolOne(to);
        }
        if (from.charAt(0) != to.charAt(0)) {
            throw new IllegalArgumentException("Filecoin source and recipient use different network prefixes");
        }
        this.nonce = nonce;
        this.gasLimit = gasLimit;
        if (complete) {
            if (nonce < 0 || gasLimit <= 0) {
                throw new IllegalArgumentException("Filecoin nonce and gas limit must be explicit and valid");
            }
            this.gasFeeCap = validateAmount("gasFeeCap", gasFeeCap);
            this.gasPremium = validateAmount("gasPremium", gasPremium);
            if (gasPremium.compareTo(gasFeeCap) > 0) {
                throw new IllegalArgumentException("Gas premium exceeds fee cap");
            }
        } else {
            this.gasFeeCap = null;
            this.gasPremium = null;
        }
    }

    /**
     * Explicit native-secp256k1 source to an independently reviewed FEVM recipient.
     * Binds InvokeEVM and empty calldata: smart-contract receipt code may execute. Verify target
     * behavior, network, funding and gas on the intended node before authorizing; no arbitrary
     * contract calls or delegated-sender signatures are exposed here.
     */
    public static FileTransaction toEvmRecipient(String from, FilecoinEvmAddress target, BigInteger amount,
                            long nonce, long gasLimit, BigInteger gasFeeCap, BigInteger gasPremium) {
        if (target == null) throw new IllegalArgumentException("Expected a reviewed Filecoin EVM recipient");
        return new FileTransaction(from, target.toFilecoinAddress(), amount, nonce, gasLimit,
                gasFeeCap, gasPremium, true, INVOKE_EVM);
    }

    public FileTransaction withGas(long nonce, long gasLimit, BigInteger gasFeeCap, BigInteger gasPremium) {
        return new FileTransaction(from, to, amount, nonce, gasLimit, gasFeeCap, gasPremium, true, method);
    }

    /** Method and recipient for any separately reconstructed unsigned Lotus message. */
    public long getMethod() { return method; }
    public String getRecipient() { return to; }

    private static BigInteger validateAmount(String name, BigInteger value) {
        if (value == null || value.signum() < 0
                || value.bitLength() > (TOKEN_AMOUNT_MAX_BYTES - 1) * Byte.SIZE) {
            throw new IllegalArgumentException("Invalid Filecoin " + name);
        }
        return value;
    }

    private static byte[] tokenAmountBytes(BigInteger value) {
        if (value.signum() == 0) {
            return new byte[0];
        }
        byte[] amount = value.toByteArray();
        // Lotus represents positive amounts as a zero sign byte plus the unsigned magnitude.
        return amount[0] == 0 ? amount : ByteUtil.concat(new byte[] {0}, amount);
    }

    /** Returns the canonical unsigned message bytes (not a signed-message envelope). */
    public byte[] encodeUnsigned() {
        if (gasFeeCap == null || gasPremium == null) {
            throw new IllegalStateException("Set explicit Filecoin nonce and gas terms before signing");
        }
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            new CborEncoder(out).encode(new CborBuilder().addArray()
                    .add(0).add(destination).add(source).add(nonce).add(tokenAmountBytes(amount))
                    .add(gasLimit).add(tokenAmountBytes(gasFeeCap)).add(tokenAmountBytes(gasPremium))
                    .add(method).add(new byte[0]).end().build());
            return out.toByteArray();
        } catch (CborException e) {
            throw new TokenException("Filecoin message encoding failed", e);
        }
    }

    private static byte[] cidBytes(byte[] encoded) {
        return ByteUtil.concat(CID_PREFIX, Hash.blake2b(encoded, 256));
    }

    /** CIDv1 string for the unsigned message, suitable for independent comparison with Lotus. */
    public String unsignedMessageCid() {
        return "b" + BaseEncoding.base32().lowerCase().omitPadding().encode(cidBytes(encodeUnsigned()));
    }

    /**
     * Returns a base64 RSV payload and the hex digest used for signature generation
     * (legacy TxSignResult hash field, not the unsigned or signed message CID).
     */
    public TxSignResult sign(byte[] privateKey) {
        byte[] digest = Hash.blake2b(cidBytes(encodeUnsigned()), 256);
        if (privateKey == null || privateKey.length != 32) {
            throw new IllegalArgumentException("Filecoin private key must be 32 bytes");
        }
        byte[] signingAddress = FilecoinAddressCreator.decodeProtocolOne(
                new FilecoinAddressCreator().canonicalFromPrivateKey(privateKey, from.charAt(0) == 'f'));
        if (!MessageDigest.isEqual(source, signingAddress)) {
            throw new IllegalArgumentException("Filecoin signing key does not match the sender");
        }
        SignatureData signature = EthereumSign.signDigest(digest, privateKey);
        byte[] rsv = ByteUtil.concat(ByteUtil.concat(signature.getR(), signature.getS()),
                new byte[] {(byte) (signature.getV() - 27)});
        return new TxSignResult(Base64.getEncoder().encodeToString(rsv), NumericUtil.bytesToHex(digest));
    }

    @Override
    public TxSignResult signTransaction(String chainId, String password, Wallet wallet) {
        if (!ChainType.FILECOIN.equals(wallet.getMetadata().getChainType())) {
            throw new IllegalArgumentException("Expected a Filecoin keystore");
        }
        byte[] privateKey = wallet.decryptMainKey(password);
        try {
            return sign(privateKey);
        } finally {
            Arrays.fill(privateKey, (byte) 0);
        }
    }
}
