package org.consenlabs.tokencore.wallet.transaction;

import java.math.BigInteger;
import java.time.Instant;
import java.util.Objects;
import org.consenlabs.tokencore.wallet.address.CosmosAddressCreator;

/**
 * Offline ICS-20 token transfer over a reviewed classic IBC v1 transfer channel.
 * No RPC, acknowledgement, refund, relaying, IBC v2, or packet forwarding.
 */
public final class CosmosIbcTransfer {
    public static final String TYPE_URL = "/ibc.applications.transfer.v1.MsgTransfer";
    public static final String SOURCE_PORT = "transfer";

    private final ReviewedRoute route;
    private final String sender;
    private final String receiver;
    private final String denom;
    private final BigInteger amount;
    private final Timeout timeout;
    private final CosmosDirectSigner signer;

    /**
     * Route and account state are inputs from the caller's independent review;
     * neither address syntax nor transaction signing proves the route is live.
     */
    public CosmosIbcTransfer(ReviewedRoute route, String sender, String receiver,
            String denom, BigInteger amount, Timeout timeout, SourceTransaction feesAndState) {
        this.route = Objects.requireNonNull(route, "Reviewed IBC route is required");
        this.timeout = Objects.requireNonNull(timeout, "An explicit IBC packet timeout is required");
        Objects.requireNonNull(feesAndState, "Source transaction fees and state are required");
        new CosmosAddressCreator(route.destinationPrefix).decodeAddress(receiver);
        this.sender = sender;
        this.receiver = receiver;
        this.denom = CosmosDirectSigner.validateDenom(denom);
        if (this.denom.startsWith("ibc/") && !this.denom.matches("ibc/[A-F0-9]{64}")) {
            throw new IllegalArgumentException("An IBC voucher denomination must contain a canonical uppercase trace hash");
        }
        this.amount = CosmosDirectSigner.validateAmount("IBC transfer amount", amount, true);
        this.signer = new CosmosDirectSigner(route.sourcePrefix, route.sourceChainId, sender,
                feesAndState.feeDenom, feesAndState.fee, feesAndState.accountNumber, feesAndState.sequence,
                feesAndState.gas, feesAndState.transactionMemo, feesAndState.transactionTimeoutHeight);
    }

    /** Encodes an unsigned MsgTransfer value; not a packet, acknowledgement or submitted transaction. */
    public byte[] encodeMessage() {
        return CosmosDirectSigner.proto(output -> {
            output.writeString(1, SOURCE_PORT);
            output.writeString(2, route.sourceChannel);
            output.writeByteArray(3, CosmosDirectSigner.coin(denom, amount));
            output.writeString(4, sender);
            output.writeString(5, receiver);
            // ICS-20's gogoproto Height is non-nullable. For a classic
            // timestamp-only tx, the canonical SDK wire includes an empty Height.
            output.writeByteArray(6, CosmosDirectSigner.proto(height -> {
                CosmosDirectSigner.writeUInt64(height, 1, timeout.revisionNumber);
                CosmosDirectSigner.writeUInt64(height, 2, timeout.revisionHeight);
            }));
            CosmosDirectSigner.writeUInt64(output, 7, timeout.timestampNanos);
            // No packet memo, encoding override, channel aliasing or IBC v2 options.
        });
    }

    /** Returns a signed source-chain TxRaw and its hash, after checking the expected route. */
    public TxSignResult sign(ReviewedRoute expectedRoute, byte[] privateKey) {
        if (!route.matches(expectedRoute)) {
            throw new IllegalArgumentException("IBC source channel or reviewed chain route does not match");
        }
        return signer.sign(TYPE_URL, encodeMessage(), expectedRoute.sourceChainId, privateKey);
    }

    /**
     * Bind the source-chain transfer channel to the intended counterparty network
     * and account prefixes. Only source port/channel and source consensus chain ID
     * appear in signed wire fields. The destination chain ID is independent
     * caller review information and must be verified against the channel's client.
     */
    public static final class ReviewedRoute {
        private final String sourceChainId;
        private final String sourcePrefix;
        private final String sourceChannel;
        private final String destinationChainId;
        private final String destinationPrefix;

        public ReviewedRoute(String sourceChainId, String sourcePrefix, String sourceChannel,
                String destinationChainId, String destinationPrefix) {
            this.sourceChainId = CosmosDirectSigner.validateChainId(sourceChainId);
            this.destinationChainId = CosmosDirectSigner.validateChainId(destinationChainId);
            if (this.sourceChainId.equals(this.destinationChainId)) {
                throw new IllegalArgumentException("This IBC builder requires distinct reviewed chain IDs");
            }
            new CosmosAddressCreator(sourcePrefix);
            new CosmosAddressCreator(destinationPrefix);
            if (sourceChannel == null || !sourceChannel.matches("channel-(?:0|[1-9][0-9]{0,19})")) {
                throw new IllegalArgumentException("Expected a classic IBC v1 channel-N identifier");
            }
            CosmosDirectSigner.uint64("channel sequence", new BigInteger(sourceChannel.substring(8)), false);
            this.sourceChannel = sourceChannel;
            this.sourcePrefix = sourcePrefix;
            this.destinationPrefix = destinationPrefix;
        }

        public String sourceChainId() { return sourceChainId; }
        public String sourceChannel() { return sourceChannel; }
        public String destinationChainId() { return destinationChainId; }

        private boolean matches(ReviewedRoute other) {
            return other != null && sourceChainId.equals(other.sourceChainId) && sourcePrefix.equals(other.sourcePrefix)
                    && sourceChannel.equals(other.sourceChannel) && destinationChainId.equals(other.destinationChainId)
                    && destinationPrefix.equals(other.destinationPrefix);
        }
    }

    /** Absolute packet time and/or counterparty revision height, not a source transaction deadline. */
    public static final class Timeout {
        private final long revisionNumber;
        private final long revisionHeight;
        private final long timestampNanos;

        private Timeout(BigInteger revisionNumber, BigInteger revisionHeight, BigInteger timestampNanos) {
            this.revisionNumber = CosmosDirectSigner.uint64("IBC destination revision number", revisionNumber, false);
            this.revisionHeight = CosmosDirectSigner.uint64("IBC destination revision height", revisionHeight, false);
            this.timestampNanos = CosmosDirectSigner.uint64("IBC Unix timeout in nanoseconds", timestampNanos, false);
            if ((this.revisionHeight == 0 && this.timestampNanos == 0)
                    || (this.revisionHeight == 0 && this.revisionNumber != 0)) {
                throw new IllegalArgumentException("IBC timeout needs a nonzero destination height or timestamp");
            }
        }

        public static Timeout atTimestampNanos(BigInteger absoluteUnixNanoseconds) {
            return new Timeout(BigInteger.ZERO, BigInteger.ZERO, absoluteUnixNanoseconds);
        }

        /** Avoids accidental seconds/milliseconds input where IBC requires Unix nanoseconds. */
        public static Timeout atInstant(Instant timeout) {
            Objects.requireNonNull(timeout, "IBC packet expiry instant is required");
            BigInteger nanos = BigInteger.valueOf(timeout.getEpochSecond())
                    .multiply(BigInteger.valueOf(1_000_000_000L)).add(BigInteger.valueOf(timeout.getNano()));
            return atTimestampNanos(nanos);
        }

        public static Timeout atHeight(BigInteger revisionNumber, BigInteger revisionHeight) {
            return new Timeout(revisionNumber, revisionHeight, BigInteger.ZERO);
        }

        /** The packet expires when either supplied counterparty limit is reached. */
        public static Timeout atHeightOrTimestamp(BigInteger revisionNumber, BigInteger revisionHeight,
                BigInteger absoluteUnixNanoseconds) {
            CosmosDirectSigner.uint64("IBC destination revision height", revisionHeight, true);
            CosmosDirectSigner.uint64("IBC Unix timeout in nanoseconds", absoluteUnixNanoseconds, true);
            return new Timeout(revisionNumber, revisionHeight, absoluteUnixNanoseconds);
        }
    }

    /** Source-chain account state, gas and fees, all checked before signing. */
    public static final class SourceTransaction {
        private final BigInteger accountNumber;
        private final BigInteger sequence;
        private final BigInteger gas;
        private final String feeDenom;
        private final BigInteger fee;
        private final String transactionMemo;
        private final BigInteger transactionTimeoutHeight;

        public SourceTransaction(BigInteger accountNumber, BigInteger sequence, BigInteger gas,
                String feeDenom, BigInteger fee, String transactionMemo, BigInteger transactionTimeoutHeight) {
            this.accountNumber = accountNumber;
            this.sequence = sequence;
            this.gas = gas;
            this.feeDenom = feeDenom;
            this.fee = fee;
            this.transactionMemo = transactionMemo;
            this.transactionTimeoutHeight = transactionTimeoutHeight;
        }

        public static SourceTransaction noMemo(BigInteger accountNumber, BigInteger sequence, BigInteger gas,
                String feeDenom, BigInteger fee) {
            return new SourceTransaction(accountNumber, sequence, gas, feeDenom, fee, "", BigInteger.ZERO);
        }
    }
}
