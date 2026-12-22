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

/** Offline DOT keep-alive payment using one explicitly pinned Polkadot Asset Hub runtime. */
public final class PolkadotAssetHubTransfer {
    public static final String SPEC_NAME = "statemint";
    public static final long SPEC_VERSION = 2_007_002;
    public static final long TRANSACTION_VERSION = 15;
    public static final String GENESIS_HASH = "0x68d56f15f85d3136970ec16946040bc1752654e906147f7e43e9d539d7c3de2f";
    public static final String METADATA_HASH = "0xd7c692b68b7c6955535d058340e0701886812120325d253ffcc0dcb78320345d";
    private static final byte[] GENESIS_BYTES = NumericUtil.hexToBytes(GENESIS_HASH);
    private static final byte[] METADATA_BYTES = NumericUtil.hexToBytes(METADATA_HASH);
    private final PolkadotAssetHubV4 envelope;
    private final byte[] receiver;
    private final BigInteger amount;

    /**
     * Runtime pin and checkpoint must be independently obtained/verified for the intended
     * chain. This supports a 64-block mortal extrinsic, AccountId32 receivers, and DOT fees.
     */
    public PolkadotAssetHubTransfer(RuntimePin pin, String sender, String recipient,
            BigInteger planck, long nonce, BigInteger nativeTip, long checkpointHeight, String checkpointHash) {
        Objects.requireNonNull(pin, "verified runtime pin");
        byte[] senderId = PolkadotSs58AddressCreator.decode(sender);
        receiver = PolkadotSs58AddressCreator.decode(recipient);
        if (Arrays.equals(senderId, receiver) || Arrays.equals(receiver, new byte[32])) {
            throw new IllegalArgumentException("Invalid destination for a local DOT payment");
        }
        amount = requireU128("amount", planck, true);
        envelope = new PolkadotAssetHubV4(senderId, nonce, nativeTip, checkpointHeight, checkpointHash);
    }

    /** First block at which this 64-block mortal extrinsic is no longer valid. */
    public long getExpiryBlock() { return envelope.expiryBlock(); }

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
    public byte[] encodeSigningPayload() { return envelope.encodeSigningPayload(encodeCall()); }

    public TxSignResult sign(byte[] seed) { return envelope.sign(encodeCall(), seed); }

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
