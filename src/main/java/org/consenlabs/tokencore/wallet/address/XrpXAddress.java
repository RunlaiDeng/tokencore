package org.consenlabs.tokencore.wallet.address;

import java.util.Arrays;

/**
 * An XRPL X-address: a classic account plus an optional unsigned 32-bit tag
 * and a mainnet or non-mainnet prefix. This is an address transport format,
 * not an on-chain account type or a chain ID.
 */
public final class XrpXAddress {
    public enum Network {
        MAINNET(0x05, 0x44), TEST_NETWORK(0x04, 0x93);

        private final int first;
        private final int second;

        Network(int first, int second) {
            this.first = first;
            this.second = second;
        }
    }

    private static final int PAYLOAD_BYTES = 31;
    private static final int ENCODED_LENGTH = 47;
    private static final int ACCOUNT_START = 2;
    private static final int TAG_FLAG = 22;
    private static final int TAG_START = 23;
    private static final int TAG_END = 27;
    private static final long MAX_TAG = 0xffffffffL;

    private final String classicAddress;
    private final Long destinationTag;
    private final Network network;

    private XrpXAddress(String classicAddress, Long destinationTag, Network network) {
        this.classicAddress = classicAddress;
        this.destinationTag = destinationTag;
        this.network = network;
    }

    public String getClassicAddress() {
        return classicAddress;
    }

    /** Null means no tag; it is distinct from tag zero. */
    public Long getDestinationTag() {
        return destinationTag;
    }

    public Network getNetwork() {
        return network;
    }

    public static String encode(String classicAddress, Long destinationTag, Network network) {
        if (network == null) {
            throw new IllegalArgumentException("An explicit XRP address network is required");
        }
        if (destinationTag != null && (destinationTag < 0 || destinationTag > MAX_TAG)) {
            throw new IllegalArgumentException("XRP destination tag must fit an unsigned 32-bit value");
        }
        byte[] account = XrpAddressCreator.decodeClassic(classicAddress);
        byte[] value = new byte[PAYLOAD_BYTES];
        value[0] = (byte) network.first;
        value[1] = (byte) network.second;
        System.arraycopy(account, 0, value, ACCOUNT_START, account.length);
        if (destinationTag != null) {
            value[TAG_FLAG] = 1;
            for (int i = TAG_START; i < TAG_END; i++) {
                value[i] = (byte) (destinationTag >>> (8 * (i - TAG_START)));
            }
        }
        return XrpAddressCreator.encodeChecked(value);
    }

    public static XrpXAddress decode(String address) {
        if (address == null || address.length() != ENCODED_LENGTH) {
            throw new IllegalArgumentException("Expected an XRP Ledger X-address");
        }
        byte[] value = XrpAddressCreator.decodeChecked(address);
        if (value.length != PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Invalid XRP X-address payload length");
        }
        Network network;
        if (hasPrefix(value, Network.MAINNET)) {
            network = Network.MAINNET;
        } else if (hasPrefix(value, Network.TEST_NETWORK)) {
            network = Network.TEST_NETWORK;
        } else {
            throw new IllegalArgumentException("Invalid XRP X-address network prefix");
        }
        int flag = value[TAG_FLAG] & 0xff;
        if (flag != 0 && flag != 1) {
            throw new IllegalArgumentException("Unsupported XRP X-address tag format");
        }
        // The current format reserves four bytes for future tags. Reject
        // nonzero data instead of silently dropping any possible tag bits.
        for (int i = flag == 0 ? TAG_START : TAG_END; i < PAYLOAD_BYTES; i++) {
            if (value[i] != 0) {
                throw new IllegalArgumentException("Noncanonical XRP X-address tag data");
            }
        }
        Long tag = null;
        if (flag == 1) {
            long unpacked = 0;
            for (int i = TAG_START; i < TAG_END; i++) {
                unpacked |= (value[i] & 0xffL) << (8 * (i - TAG_START));
            }
            tag = unpacked;
        }
        String classic = XrpAddressCreator.encodeClassic(Arrays.copyOfRange(value, ACCOUNT_START, TAG_FLAG));
        return new XrpXAddress(classic, tag, network);
    }

    private static boolean hasPrefix(byte[] value, Network network) {
        return (value[0] & 0xff) == network.first && (value[1] & 0xff) == network.second;
    }
}
