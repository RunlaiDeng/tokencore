package io.github.runlaideng.tokencore.ton;

import java.math.BigInteger;
import java.util.Base64;
import java.util.Collections;
import java.util.Objects;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.ton.ton4j.address.Address;
import org.ton.ton4j.cell.Cell;
import org.ton.ton4j.cell.CellBuilder;
import org.ton.ton4j.tlb.ActionSendMsg;
import org.ton.ton4j.tlb.CurrencyCollection;
import org.ton.ton4j.tlb.ExternalMessageInInfo;
import org.ton.ton4j.tlb.InternalMessageInfoRelaxed;
import org.ton.ton4j.tlb.Message;
import org.ton.ton4j.tlb.MessageRelaxed;
import org.ton.ton4j.tlb.MsgAddressIntStd;
import org.ton.ton4j.tlb.OutList;
import org.ton.ton4j.tlb.StateInit;

/**
 * Offline external signing for one Wallet V5R1 native TON or standard TEP-74
 * jetton request in workchain 0, with the built-in client wallet-ID scheme.
 * No wallet deployment, extension, gasless flow, RPC or broadcast.
 */
public final class TonV5R1Transfer {
    private static final long AUTH_SIGNED_EXTERNAL = 0x7369676eL;
    private static final long SEND_MESSAGE_ACTION = 0x0ec3c86dL;
    private static final long JETTON_TRANSFER = 0x0f8a7ea5L;
    // V5 external actions must enable IGNORE_ERRORS; pay message fees separately.
    private static final int SEND_MODE = 3;

    private final long walletId;
    private final Address sender;
    private final Address destination;
    private final BigInteger coins;
    private final long seqno;
    private final long validUntil;
    private final boolean bounce;
    private final Cell body;

    private TonV5R1Transfer(long walletId, Address sender, Address destination, BigInteger coins,
            long seqno, long validUntil, boolean bounce, Cell body) {
        this.walletId = walletId;
        this.sender = sender;
        this.destination = destination;
        this.coins = boundedAmount(coins, "outer TON amount", false);
        this.seqno = TonV4R2Transfer.uint32(seqno, "sequence number", false);
        this.validUntil = TonV4R2Transfer.uint32(validUntil, "expiry", false);
        this.bounce = bounce;
        this.body = body;
        if (sender.toRaw().equals(destination.toRaw())) {
            throw new IllegalArgumentException("The sending V5 wallet and destination must be distinct");
        }
    }

    /** Standard client wallet ID, returned as the unsigned encoding of its 32 bits. */
    public static long walletId(TonV4R2Transfer.Network network, int subwallet) {
        Objects.requireNonNull(network, "network");
        if (subwallet < 0 || subwallet > 0x7fff) {
            throw new IllegalArgumentException("V5R1 basechain subwallet must fit uint15");
        }
        int globalId = network == TonV4R2Transfer.Network.MAINNET ? -239 : -3;
        return Integer.toUnsignedLong(globalId ^ (0x8000_0000 | subwallet));
    }

    public static String deriveAddress(TonV4R2Transfer.Network network, int subwallet, byte[] seed) {
        return address(walletId(network, subwallet), TonV4R2Transfer.privateKey(seed)).toRaw();
    }

    public static String deriveFriendlyAddress(TonV4R2Transfer.Network network, int subwallet,
            byte[] seed, boolean bounceable) {
        return address(walletId(network, subwallet), TonV4R2Transfer.privateKey(seed))
                .toString(true, true, bounceable, network == TonV4R2Transfer.Network.TESTNET);
    }

    /** Native payment from a deployed wallet with a positive seqno. */
    public static TonV5R1Transfer nativePayment(TonV4R2Transfer.Network network, int subwallet,
            String sender, String recipient, BigInteger nanoTon, long seqno, long validUntil, boolean bounce) {
        return new TonV5R1Transfer(walletId(network, subwallet),
                TonV4R2Transfer.parseAddress(sender, network, null),
                TonV4R2Transfer.parseAddress(recipient, network, bounce),
                nanoTon, seqno, validUntil, bounce, null);
    }

    /**
     * Prepares a standard jetton transfer from a reviewed sender jetton wallet.
     * The caller establishes the owner's and master's addresses from verified
     * state on the intended network, not a token symbol, and supplies gas.
     * The response destination is the signing owner. No custom/forward payload.
     */
    public static TonV5R1Transfer jettonPayment(TonV4R2Transfer.Network network, int subwallet,
            String sender, ReviewedJettonWallet reviewedWallet, String expectedMaster, String recipientOwner,
            BigInteger amountBaseUnits, BigInteger attachedNanoTon, BigInteger forwardNanoTon, BigInteger queryId,
            long seqno, long validUntil) {
        Objects.requireNonNull(reviewedWallet, "reviewedWallet");
        Address owner = TonV4R2Transfer.parseAddress(sender, network, null);
        Address master = TonV4R2Transfer.parseAddress(expectedMaster, network, null);
        Address recipient = TonV4R2Transfer.parseAddress(recipientOwner, network, null);
        if (network != reviewedWallet.network || !owner.toRaw().equals(reviewedWallet.owner.toRaw())
                || !master.toRaw().equals(reviewedWallet.master.toRaw())) {
            throw new IllegalArgumentException("Reviewed jetton wallet does not match this network, owner and master");
        }
        if (owner.toRaw().equals(recipient.toRaw())) {
            throw new IllegalArgumentException("Jetton recipient owner must differ from the sender owner");
        }
        BigInteger amount = boundedAmount(amountBaseUnits, "jetton amount", false);
        BigInteger attached = boundedAmount(attachedNanoTon, "attached TON", false);
        BigInteger forward = boundedAmount(forwardNanoTon, "forwarded TON", true);
        if (forward.compareTo(attached) >= 0 || queryId == null || queryId.signum() < 0 || queryId.bitLength() > 64) {
            throw new IllegalArgumentException("Forwarded TON must be below attached TON; query ID must fit uint64");
        }
        Cell jettonBody = CellBuilder.beginCell()
                .storeUint(JETTON_TRANSFER, 32).storeUint(queryId, 64).storeCoins(amount)
                .storeAddress(recipient).storeAddress(owner)
                .storeBit(false) // no custom payload
                .storeCoins(forward)
                .storeBit(false) // inline empty forward payload
                .endCell();
        return new TonV5R1Transfer(walletId(network, subwallet), owner, reviewedWallet.wallet,
                attached, seqno, validUntil, true, jettonBody);
    }

    public Signed sign(byte[] seed) {
        Ed25519PrivateKeyParameters key = TonV4R2Transfer.privateKey(seed);
        if (!sender.toRaw().equals(address(walletId, key).toRaw())) {
            throw new IllegalArgumentException("TON seed does not match the V5 sender and wallet ID");
        }
        MessageRelaxed payment = MessageRelaxed.builder()
                .info(InternalMessageInfoRelaxed.builder()
                        .bounce(bounce).dstAddr(MsgAddressIntStd.of(destination))
                        .value(CurrencyCollection.builder().coins(coins).build()).build())
                .body(body).build();
        ActionSendMsg action = ActionSendMsg.builder().magic(SEND_MESSAGE_ACTION).mode(SEND_MODE).outMsg(payment).build();
        Cell actions = OutList.builder().actions(Collections.singletonList(action)).build().toCell();
        Cell signing = CellBuilder.beginCell()
                .storeUint(AUTH_SIGNED_EXTERNAL, 32)
                .storeUint(walletId, 32).storeUint(validUntil, 32).storeUint(seqno, 32)
                .storeRefMaybe(actions).storeBit(false) // no extended actions
                .endCell();
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, key);
        byte[] digest = signing.getHash();
        signer.update(digest, 0, digest.length);
        Cell signedBody = CellBuilder.beginCell().storeCell(signing).storeBytes(signer.generateSignature()).endCell();
        Message message = Message.builder()
                .info(ExternalMessageInInfo.builder().dstAddr(MsgAddressIntStd.of(sender)).build())
                .body(signedBody).build();
        Base64.Encoder encoder = Base64.getEncoder();
        return new Signed(encoder.encodeToString(message.toCell().toBoc(true, false)),
                encoder.encodeToString(message.getNormalizedHash()));
    }

    private static Address address(long walletId, Ed25519PrivateKeyParameters key) {
        Cell data = CellBuilder.beginCell().storeBit(true).storeUint(0, 32).storeUint(walletId, 32)
                .storeBytes(key.generatePublicKey().getEncoded()).storeBit(false).endCell();
        return StateInit.builder().code(TonWalletCode.v5r1()).data(data).build().getAddress();
    }

    private static BigInteger boundedAmount(BigInteger amount, String label, boolean allowZero) {
        if (amount == null || amount.signum() < (allowZero ? 0 : 1) || amount.bitLength() > 120) {
            throw new IllegalArgumentException("Invalid TON VarUInteger16 " + label);
        }
        return amount;
    }

    /** The supplied wallet/master/owner tuple is review evidence, not an on-chain proof. */
    public static final class ReviewedJettonWallet {
        private final TonV4R2Transfer.Network network;
        private final Address wallet;
        private final Address owner;
        private final Address master;

        public ReviewedJettonWallet(TonV4R2Transfer.Network network, String wallet, String owner, String master) {
            this.network = Objects.requireNonNull(network, "network");
            this.wallet = TonV4R2Transfer.parseAddress(wallet, network, true);
            this.owner = TonV4R2Transfer.parseAddress(owner, network, null);
            this.master = TonV4R2Transfer.parseAddress(master, network, null);
            if (this.wallet.toRaw().equals(this.owner.toRaw()) || this.wallet.toRaw().equals(this.master.toRaw())
                    || this.owner.toRaw().equals(this.master.toRaw())) {
                throw new IllegalArgumentException("Jetton wallet, owner and master must be distinct");
            }
        }
    }

    public static final class Signed {
        private final String bocBase64;
        private final String normalizedMessageHashBase64;

        private Signed(String bocBase64, String normalizedMessageHashBase64) {
            this.bocBase64 = bocBase64;
            this.normalizedMessageHashBase64 = normalizedMessageHashBase64;
        }

        public String getBocBase64() { return bocBase64; }

        /** External message hash only; this is not a transaction ID or confirmation. */
        public String getNormalizedMessageHashBase64() { return normalizedMessageHashBase64; }
    }
}
