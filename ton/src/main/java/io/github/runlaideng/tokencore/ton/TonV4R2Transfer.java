package io.github.runlaideng.tokencore.ton;

import java.math.BigInteger;
import java.util.Base64;
import java.util.Objects;
import java.util.regex.Pattern;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.ton.ton4j.address.Address;
import org.ton.ton4j.cell.Cell;
import org.ton.ton4j.cell.CellBuilder;
import org.ton.ton4j.tlb.CurrencyCollection;
import org.ton.ton4j.tlb.ExternalMessageInInfo;
import org.ton.ton4j.tlb.InternalMessageInfoRelaxed;
import org.ton.ton4j.tlb.Message;
import org.ton.ton4j.tlb.MessageRelaxed;
import org.ton.ton4j.tlb.MsgAddressIntStd;
import org.ton.ton4j.tlb.StateInit;

/**
 * Offline, basechain-only native TON payment from a deployed Wallet V4R2.
 * No provider, arbitrary payload, plugins, deployment, Jettons, or broadcast.
 */
public final class TonV4R2Transfer {
    public static final long MAINNET_DEFAULT_WALLET_ID = 698983191L;
    private static final long UINT32_MAX = 0xffff_ffffL;
    private static final int PAY_GAS_SEPARATELY = 1;
    private static final Pattern RAW_ADDRESS = Pattern.compile("0:[0-9a-fA-F]{64}");
    private static final Pattern USER_FRIENDLY_ADDRESS = Pattern.compile("(?:[a-zA-Z0-9_\\-]{48}|[a-zA-Z0-9+/]{48})");

    public enum Network { MAINNET, TESTNET }

    private final Address sender;
    private final Address recipient;
    private final BigInteger nanoTon;
    private final long walletId;
    private final long seqno;
    private final long validUntil;
    private final boolean bounce;

    /**
     * Caller supplies already reviewed address, amount, wallet state and expiry (Unix seconds).
     * A sequence number of zero is rejected because this method cannot deploy a wallet.
     * The friendly address network and bounce flags, if present, must match the request.
     * Raw addresses do not encode a network. Never reuse the same wallet ID and key across networks.
     */
    public TonV4R2Transfer(Network network, long walletId, String sender, String recipient,
            BigInteger nanoTon, long seqno, long validUntil, boolean bounce) {
        Objects.requireNonNull(network, "network");
        this.sender = parseAddress(sender, network, null);
        this.recipient = parseAddress(recipient, network, bounce);
        this.walletId = uint32(walletId, "wallet ID", true);
        this.seqno = uint32(seqno, "sequence number", false);
        this.validUntil = uint32(validUntil, "expiry", false);
        if (nanoTon == null || nanoTon.signum() <= 0 || nanoTon.bitLength() > 120) {
            throw new IllegalArgumentException("TON amount must be a positive VarUInteger 16 value");
        }
        this.nanoTon = nanoTon;
        this.bounce = bounce;
    }

    /** Derives the raw 0:hash address for the supplied Wallet V4R2 ID and Ed25519 seed. */
    public static String deriveAddress(long walletId, byte[] ed25519Seed) {
        return address(uint32(walletId, "wallet ID", true), privateKey(ed25519Seed)).toRaw();
    }

    /** Derives a checksum-protected friendly address for the requested display network. */
    public static String deriveFriendlyAddress(Network network, long walletId, byte[] ed25519Seed,
            boolean bounceable) {
        Objects.requireNonNull(network, "network");
        return address(uint32(walletId, "wallet ID", true), privateKey(ed25519Seed))
                .toString(true, true, bounceable, network == Network.TESTNET);
    }

    /** Signs a single reviewed payment. The signer must derive the supplied sender. */
    public Signed sign(byte[] ed25519Seed) {
        Ed25519PrivateKeyParameters key = privateKey(ed25519Seed);
        if (!sender.toRaw().equals(address(walletId, key).toRaw())) {
            throw new IllegalArgumentException("TON seed does not match the sender and wallet ID");
        }
        Cell order = MessageRelaxed.builder()
                .info(InternalMessageInfoRelaxed.builder()
                        .bounce(bounce)
                        .dstAddr(MsgAddressIntStd.of(recipient))
                        .value(CurrencyCollection.builder().coins(nanoTon).build())
                        .build())
                .build().toCell();
        Cell unsignedBody = CellBuilder.beginCell()
                .storeUint(walletId, 32)
                .storeUint(validUntil, 32)
                .storeUint(seqno, 32)
                .storeUint(0, 8) // V4R2 simple send, not a plugin operation
                .storeUint(PAY_GAS_SEPARATELY, 8)
                .storeRef(order)
                .endCell();
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, key);
        byte[] digest = unsignedBody.getHash();
        signer.update(digest, 0, digest.length);
        Cell body = CellBuilder.beginCell().storeBytes(signer.generateSignature())
                .storeCell(unsignedBody).endCell();
        Message external = Message.builder()
                .info(ExternalMessageInInfo.builder().dstAddr(MsgAddressIntStd.of(sender)).build())
                .body(body).build();
        Base64.Encoder base64 = Base64.getEncoder();
        return new Signed(base64.encodeToString(external.toCell().toBoc(true, false)),
                base64.encodeToString(external.getNormalizedHash()));
    }

    private static Address address(long walletId, Ed25519PrivateKeyParameters key) {
        Cell data = CellBuilder.beginCell().storeUint(0, 32)
                .storeUint(walletId, 32).storeBytes(key.generatePublicKey().getEncoded())
                .storeBit(false).endCell(); // empty plugins map
        return StateInit.builder().code(TonWalletCode.v4r2()).data(data).build().getAddress();
    }

    private static Ed25519PrivateKeyParameters privateKey(byte[] seed) {
        if (seed == null || seed.length != 32) {
            throw new IllegalArgumentException("Expected a raw 32-byte Ed25519 seed");
        }
        return new Ed25519PrivateKeyParameters(seed, 0);
    }

    private static Address parseAddress(String value, Network network, Boolean expectedBounce) {
        if (value == null || value.length() > 66) {
            throw new IllegalArgumentException("Expected a TON basechain address");
        }
        boolean raw = RAW_ADDRESS.matcher(value).matches();
        if (!raw && !USER_FRIENDLY_ADDRESS.matcher(value).matches()) {
            throw new IllegalArgumentException("Expected a raw or user-friendly TON basechain address");
        }
        final Address address;
        try {
            address = Address.of(value);
        } catch (Error malformed) {
            // ton4j represents its address-format/checksum failures as plain java.lang.Error.
            if (malformed.getClass() != Error.class) {
                throw malformed;
            }
            throw new IllegalArgumentException("Invalid TON address or checksum", malformed);
        }
        if (address.wc != 0) {
            throw new IllegalArgumentException("Only TON basechain (workchain 0) is supported");
        }
        if (!raw && address.isTestOnly() != (network == Network.TESTNET)) {
            throw new IllegalArgumentException("TON friendly address network flag mismatch");
        }
        if (!raw && expectedBounce != null && address.isBounceable() != expectedBounce) {
            throw new IllegalArgumentException("TON recipient bounce flag mismatch");
        }
        return address;
    }

    private static long uint32(long value, String name, boolean allowZero) {
        if (value < (allowZero ? 0 : 1) || value > UINT32_MAX) {
            throw new IllegalArgumentException("Invalid TON " + name);
        }
        return value;
    }

    public static final class Signed {
        private final String bocBase64;
        private final String normalizedMessageHashBase64;

        private Signed(String bocBase64, String normalizedMessageHashBase64) {
            this.bocBase64 = bocBase64;
            this.normalizedMessageHashBase64 = normalizedMessageHashBase64;
        }

        public String getBocBase64() { return bocBase64; }

        /** Normalized external-message hash, not an executed transaction ID. */
        public String getNormalizedMessageHashBase64() { return normalizedMessageHashBase64; }
    }
}
