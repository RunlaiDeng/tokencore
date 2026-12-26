package org.consenlabs.tokencore.wallet.transaction;

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.consenlabs.tokencore.foundation.utils.ByteUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.XrpAddressCreator;
import org.consenlabs.tokencore.wallet.address.XrpXAddress;

import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Locale;

/**
 * A single-signed XRP Ledger native Payment signed offline with Ed25519.
 * Supports classic addresses, explicit fee/sequence/last-ledger values and an optional destination tag.
 * The legacy constructor and X-address factory omit NetworkID.
 * The explicit classic-address factory includes it for a reviewed network that requires it.
 */
public final class XrpPayment {
    private static final long UINT32_MAX = 0xffffffffL;
    private static final long LAST_NETWORK_ID_OMITTING_FIELD = 1024;
    private static final long MAX_DROPS = 100_000_000_000_000_000L;
    private static final long POSITIVE_XRP_AMOUNT = 0x4000000000000000L;
    private static final byte[] SIGN_PREFIX = {0x53, 0x54, 0x58, 0x00};
    private static final byte[] TX_ID_PREFIX = {0x54, 0x58, 0x4e, 0x00};

    private final String account;
    private final byte[] from;
    private final byte[] to;
    private final long amountDrops;
    private final long feeDrops;
    private final long sequence;
    private final long lastLedgerSequence;
    private final Long destinationTag;
    private final Long networkId;

    public XrpPayment(String account, String destination, long amountDrops, long feeDrops, long sequence,
                      long lastLedgerSequence, Long destinationTag) {
        this(account, destination, amountDrops, feeDrops, sequence, lastLedgerSequence, destinationTag, null);
    }

    private XrpPayment(String account, String destination, long amountDrops, long feeDrops, long sequence,
                       long lastLedgerSequence, Long destinationTag, Long networkId) {
        this.account = account;
        this.networkId = networkId;
        this.from = XrpAddressCreator.decodeClassic(account);
        this.to = XrpAddressCreator.decodeClassic(destination);
        this.amountDrops = drops("amount", amountDrops);
        this.feeDrops = drops("fee", feeDrops);
        this.sequence = uint32("sequence", sequence, true);
        this.lastLedgerSequence = uint32("lastLedgerSequence", lastLedgerSequence, true);
        this.destinationTag = destinationTag == null ? null : uint32("destinationTag", destinationTag, false);
        if (Arrays.equals(from, to)) {
            throw new IllegalArgumentException("XRP payment requires a different destination account");
        }
    }

    /**
     * Build a native payment with the recipient and exact destination tag from
     * a reviewed X-address. The expected network is mandatory. The encoded
     * prefix is checked here but is not included in the signed transaction.
     */
    public static XrpPayment toXAddress(String account, String destination, XrpXAddress.Network expectedNetwork,
                                          long amountDrops, long feeDrops, long sequence, long lastLedgerSequence) {
        if (expectedNetwork == null) {
            throw new IllegalArgumentException("An explicit XRP address network is required for payment");
        }
        XrpXAddress recipient = XrpXAddress.decode(destination);
        if (recipient.getNetwork() != expectedNetwork) {
            throw new IllegalArgumentException("XRP destination X-address network does not match payment network");
        }
        return new XrpPayment(account, recipient.getClassicAddress(), amountDrops, feeDrops, sequence,
                lastLedgerSequence, recipient.getDestinationTag());
    }

    /**
     * Build a native payment to a classic address with a reviewed numeric NetworkID.
     * XRPL requires this field for IDs 1025 through uint32 max and forbids it for
     * IDs 0 through 1024. Use the ordinary classic constructor for the latter.
     * This offline factory does not discover or verify the network.
     */
    public static XrpPayment forNetworkId(String account, String destination, long networkId,
                                          long amountDrops, long feeDrops, long sequence, long lastLedgerSequence,
                                          Long destinationTag) {
        if (networkId <= LAST_NETWORK_ID_OMITTING_FIELD || networkId > UINT32_MAX) {
            throw new IllegalArgumentException("Explicit XRP NetworkID must be between 1025 and 4294967295");
        }
        return new XrpPayment(account, destination, amountDrops, feeDrops, sequence, lastLedgerSequence,
                destinationTag, networkId);
    }

    /** Returns the canonical signed binary transaction in uppercase hex and its XRP Ledger tx ID. */
    public TxSignResult sign(byte[] ed25519Seed) {
        if (ed25519Seed == null || ed25519Seed.length != Ed25519PrivateKeyParameters.KEY_SIZE) {
            throw new IllegalArgumentException("XRP Ed25519 signing seed must contain 32 bytes");
        }
        Ed25519PrivateKeyParameters key = new Ed25519PrivateKeyParameters(ed25519Seed, 0);
        byte[] rawPublicKey = key.generatePublicKey().getEncoded();
        if (!account.equals(XrpAddressCreator.fromEdPublicKey(rawPublicKey))) {
            throw new IllegalArgumentException("XRP signing key does not match the sender's classic address");
        }
        byte[] publicKey = ByteUtil.concat(new byte[] {(byte) 0xed}, rawPublicKey);
        byte[] toSign = ByteUtil.concat(SIGN_PREFIX, serialize(publicKey, null));
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, key);
        signer.update(toSign, 0, toSign.length);
        byte[] signed = serialize(publicKey, signer.generateSignature());

        return new TxSignResult(hex(signed), hex(sha512Half(ByteUtil.concat(TX_ID_PREFIX, signed))));
    }

    private byte[] serialize(byte[] publicKey, byte[] signature) {
        // Canonical type / ordinal ordering per XRPL binary format.
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        write(out, new byte[] {0x12, 0x00, 0x00}); // UInt16 TransactionType=Payment
        if (networkId != null) {
            out.write(0x21); // UInt32 field 1, included in both signing preimage and final transaction.
            writeBE(out, networkId, 4);
        }
        out.write(0x22);
        writeBE(out, 0x80000000L, 4); // tfFullyCanonicalSig
        out.write(0x24);
        writeBE(out, sequence, 4);
        if (destinationTag != null) {
            out.write(0x2e);
            writeBE(out, destinationTag, 4);
        }
        write(out, new byte[] {0x20, 0x1b});
        writeBE(out, lastLedgerSequence, 4);
        out.write(0x61);
        writeBE(out, POSITIVE_XRP_AMOUNT | amountDrops, 8);
        out.write(0x68);
        writeBE(out, POSITIVE_XRP_AMOUNT | feeDrops, 8);
        variable(out, 0x73, publicKey);
        if (signature != null) {
            variable(out, 0x74, signature);
        }
        variable(out, 0x81, from);
        variable(out, 0x83, to);
        return out.toByteArray();
    }

    private static void variable(ByteArrayOutputStream out, int field, byte[] value) {
        out.write(field);
        out.write(value.length); // fields used in Payment here are <= 192 bytes
        write(out, value);
    }

    private static void writeBE(ByteArrayOutputStream out, long value, int length) {
        for (int i = length - 1; i >= 0; i--) {
            out.write((int) (value >>> (Byte.SIZE * i)) & 0xff);
        }
    }

    private static void write(ByteArrayOutputStream out, byte[] bytes) {
        out.write(bytes, 0, bytes.length);
    }

    private static String hex(byte[] bytes) {
        return NumericUtil.bytesToHex(bytes).toUpperCase(Locale.ROOT);
    }

    private static byte[] sha512Half(byte[] bytes) {
        try {
            return Arrays.copyOf(MessageDigest.getInstance("SHA-512").digest(bytes), 32);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("The runtime has no SHA-512 provider", e);
        }
    }

    private static long uint32(String name, long value, boolean positive) {
        if (value < (positive ? 1 : 0) || value > UINT32_MAX) {
            throw new IllegalArgumentException("Invalid XRP " + name);
        }
        return value;
    }

    private static long drops(String name, long value) {
        if (value < 1 || value > MAX_DROPS) {
            throw new IllegalArgumentException("Invalid XRP " + name + " in drops");
        }
        return value;
    }
}
