package org.consenlabs.tokencore.wallet.transaction;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.PolkadotSs58AddressCreator;

import static org.consenlabs.tokencore.wallet.transaction.PolkadotAssetHubV4.compact;
import static org.consenlabs.tokencore.wallet.transaction.PolkadotAssetHubV4.decodeHash;
import static org.consenlabs.tokencore.wallet.transaction.PolkadotAssetHubV4.requireU128;
import static org.consenlabs.tokencore.wallet.transaction.PolkadotAssetHubV4.write;

/**
 * Offline native DOT XCM V5 from Polkadot Asset Hub (1000) to Polkadot People (1004) only.
 * Builds one bounded limited_teleport_assets call. Signing does not send the message.
 */
public final class PolkadotPeopleDotTeleport {
    public static final int SOURCE_PARA_ID = 1000;
    public static final int DESTINATION_PARA_ID = 1004;
    public static final String DESTINATION_SPEC_NAME = "people-polkadot";
    public static final long DESTINATION_SPEC_VERSION = 2_007_002;
    public static final long DESTINATION_TRANSACTION_VERSION = 0;
    public static final String DESTINATION_GENESIS_HASH =
            "0x67fa177a097bfa18f77ea95ab56e9bcdfeb0e5b8a40e46298bb93e16b6fc5008";
    public static final String DESTINATION_METADATA_SHA256 =
            "0x9e007594cb1ee74f565f81fc9abaa96482abb88e8a6dfb86cccd343ce0a4a6c9";
    private static final byte[] DESTINATION_GENESIS_BYTES = NumericUtil.hexToBytes(DESTINATION_GENESIS_HASH);
    private static final byte[] DESTINATION_METADATA_BYTES = NumericUtil.hexToBytes(DESTINATION_METADATA_SHA256);
    // Minimum for the default five-instruction V5 message observed in the pinned People runtime.
    private static final long REVIEWED_REF_TIME_FLOOR = 285_581_000L;
    private static final long REVIEWED_PROOF_SIZE_FLOOR = 7_186L;
    // Upper sanity bounds from the reviewed People runtime's System.BlockWeights.max_block.
    // These are not acceptable target limits by themselves; the exact XCM must be dry-run.
    private static final long BLOCK_REF_TIME_LIMIT = 2_000_000_000_000L;
    private static final long BLOCK_PROOF_SIZE_LIMIT = 10_485_760L;

    private final PolkadotAssetHubV4 envelope;
    private final byte[] beneficiary;
    private final BigInteger grossPlanck;
    private final long refTime;
    private final long proofSize;

    /**
     * Supply a fresh finalized source checkpoint and reviewed destination XCM weight.
     * Destination execution fees are deducted from grossPlanck; it is not a minimum
     * received amount. Review both executions and costs independently before signing.
     * Neither a live preflight nor an inclusion/receipt check is performed by this builder.
     */
    public PolkadotPeopleDotTeleport(RoutePin route, String sender, String recipient, BigInteger grossPlanck,
            long refTime, long proofSize, long nonce, BigInteger nativeTip, long checkpointHeight,
            String checkpointHash) {
        Objects.requireNonNull(route, "verified People DOT route");
        beneficiary = PolkadotSs58AddressCreator.decode(recipient);
        if (Arrays.equals(beneficiary, new byte[32])) {
            throw new IllegalArgumentException("Invalid People AccountId32 beneficiary");
        }
        this.grossPlanck = requireU128("gross DOT amount", grossPlanck, true);
        if (refTime < REVIEWED_REF_TIME_FLOOR || refTime > BLOCK_REF_TIME_LIMIT
                || proofSize < REVIEWED_PROOF_SIZE_FLOOR || proofSize > BLOCK_PROOF_SIZE_LIMIT) {
            throw new IllegalArgumentException("Require a reviewed XCM weight within the pinned People route bounds");
        }
        this.refTime = refTime;
        this.proofSize = proofSize;
        envelope = new PolkadotAssetHubV4(PolkadotSs58AddressCreator.decode(sender), nonce, nativeTip,
                checkpointHeight, checkpointHash);
    }

    /** First source block after the signed 64-block mortality period ends. */
    public long getExpiryBlock() { return envelope.expiryBlock(); }

    /** The SCALE-encoded source RuntimeCall, not a complete extrinsic. */
    public byte[] encodeCall() {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(31); // PolkadotXcm
        out.write(9);  // limited_teleport_assets, exact in the pinned V15 runtime metadata
        out.write(5);  // VersionedLocation::V5 destination
        out.write(1);  // Parent relay
        out.write(1);  // Junctions::X1
        out.write(0);  // Junction::Parachain
        compact(out, BigInteger.valueOf(DESTINATION_PARA_ID));

        out.write(5);  // VersionedLocation::V5 beneficiary (relative to People)
        out.write(0);  // No parents
        out.write(1);  // Junctions::X1
        out.write(1);  // Junction::AccountId32
        out.write(0);  // Network Option::None; the destination is the explicit People sibling
        write(out, beneficiary);

        out.write(5);  // VersionedAssets::V5
        out.write(4);  // Vec length 1 (SCALE compact)
        out.write(1);  // Native DOT asset Location: one parent, no junctions
        out.write(0);  // Junctions::Here
        out.write(0);  // Fungibility::Fungible
        compact(out, grossPlanck);
        write(out, new byte[4]); // fee_asset_item: this one DOT asset, u32 index 0
        out.write(1);  // WeightLimit::Limited (never Unlimited)
        compact(out, BigInteger.valueOf(refTime));
        compact(out, BigInteger.valueOf(proofSize));
        return out.toByteArray();
    }

    /** Source-only V4 signing payload; the target runtime fingerprint is an off-chain preflight. */
    public byte[] encodeSigningPayload() { return envelope.encodeSigningPayload(encodeCall()); }

    /** Signs locally with the matching raw Ed25519 seed. Never broadcasts. */
    public TxSignResult sign(byte[] seed) { return envelope.sign(encodeCall(), seed); }

    public static final class RoutePin {
        private RoutePin() {}

        /**
         * Checks an independently observed destination runtime/profile alongside the verified
         * source pin. Pass the SHA-256 of decoded People V15 metadata, not an RFC78 digest.
         * This does not check the freshness, open HRMP channel, XCM pause status, or fees;
         * the caller must independently recheck these and dry-run both legs before signing.
         */
        public static RoutePin verifyObserved(PolkadotAssetHubTransfer.RuntimePin source,
                String destinationSpecName, long destinationSpecVersion, long destinationTransactionVersion,
                String destinationGenesis, String destinationMetadataSha256) {
            Objects.requireNonNull(source, "verified source runtime");
            if (!DESTINATION_SPEC_NAME.equals(destinationSpecName)
                    || DESTINATION_SPEC_VERSION != destinationSpecVersion
                    || DESTINATION_TRANSACTION_VERSION != destinationTransactionVersion
                    || !MessageDigest.isEqual(DESTINATION_GENESIS_BYTES, decodeHash("People genesis", destinationGenesis))
                    || !MessageDigest.isEqual(DESTINATION_METADATA_BYTES, decodeHash("People V15 metadata SHA-256",
                            destinationMetadataSha256))) {
                throw new IllegalArgumentException("Unsupported Polkadot People destination runtime profile");
            }
            return new RoutePin();
        }
    }
}
