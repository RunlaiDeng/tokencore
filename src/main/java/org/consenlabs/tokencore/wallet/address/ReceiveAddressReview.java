package org.consenlabs.tokencore.wallet.address;

import java.math.BigInteger;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.StringJoiner;

/**
 * Offline review of public receiving addresses under caller-selected format and network rules.
 * This class never detects the chain from an address. It does not check ownership, account
 * state, token compatibility, or the destination's ability to receive a payment.
 */
public final class ReceiveAddressReview {
    private static final String UNBOUND = "NETWORK_NOT_ENCODED";
    private static final String SHARED = "SHARED_NETWORK_PREFIX";
    private final Map<String, String> result = new LinkedHashMap<>();
    private final StringJoiner warnings = new StringJoiner(",");
    private final String network;
    private final String address;

    private ReceiveAddressReview(String family, String network, String address) {
        this.network = network;
        this.address = address;
        result.put("family", family);
        result.put("network", network);
        result.put("address", address);
    }

    /**
     * @param fields exactly three nonempty ASCII strings: family, network and address.
     *               See docs/receive-address-review.md for the case-sensitive format profiles.
     * @return an immutable snapshot containing family, network, canonical address, format,
     *         comma-separated warnings (possibly empty) and any routing details
     * @throws IllegalArgumentException for malformed, unsupported or inconsistent input
     */
    public static Map<String, String> review(Map<String, String> fields) {
        if (fields == null || fields.size() != 3) {
            throw new IllegalArgumentException("Expected family, network and address");
        }
        // Check actual key spellings even for maps with case-insensitive lookup.
        for (Object key : fields.keySet()) {
            if (!"family".equals(key) && !"network".equals(key) && !"address".equals(key)) {
                throw new IllegalArgumentException("Unexpected address review field");
            }
        }
        String family = field(fields.get("family"), 16);
        String network = field(fields.get("network"), 78);
        String address = field(fields.get("address"), 128);
        return new ReceiveAddressReview(family, network, address).inspect(family);
    }

    private static String field(Object value, int limit) {
        if (!(value instanceof String)) throw new IllegalArgumentException("Expected a string");
        String input = (String) value;
        if (input.isEmpty() || input.length() > limit || !input.matches("[!-~]+")) {
            throw new IllegalArgumentException("Invalid address review field");
        }
        return input;
    }

    private Map<String, String> inspect(String family) {
        switch (family) {
            case "BITCOIN":
                bitcoin();
                break;
            case "BCH":
                BitcoinCashAddress cash = BitcoinCashAddress.decode(BitcoinCashAddress.Network.valueOf(network), address);
                result.put("address", cash.encode());
                result.put("format", cash.getType().name());
                break;
            case "TON":
                ton();
                break;
            case "EVM":
                if (!network.matches("[1-9][0-9]*") || new BigInteger(network).bitLength() > 256) {
                    throw new IllegalArgumentException("Expected positive decimal EVM chain ID");
                }
                evm(false);
                break;
            case "XDC":
                requireNetwork("50", "51");
                evm(true);
                break;
            case "SS58":
                if (!network.matches("0|[1-9][0-9]{0,4}")) {
                    throw new IllegalArgumentException("Expected decimal SS58 format number");
                }
                Ss58AccountId32.decode(Integer.parseInt(network), address);
                result.put("format", "SS58_ACCOUNT_ID32");
                warnings.add(SHARED);
                break;
            case "XRP":
                xrp();
                break;
            case "STELLAR":
                stellar();
                break;
            case "SOLANA":
                requireNetwork("MAINNET", "TESTNET", "DEVNET");
                SolanaAddressCreator.decodeAddress(address);
                result.put("format", "BASE58_32");
                warnings.add(UNBOUND).add("NO_CHECKSUM");
                if ("11111111111111111111111111111111".equals(address)) warnings.add("SYSTEM_PROGRAM");
                break;
            default:
                throw new IllegalArgumentException("Unsupported address family");
        }
        result.put("warnings", warnings.toString());
        return Collections.unmodifiableMap(result);
    }

    private void requireNetwork(String... choices) {
        for (String choice : choices) {
            if (choice.equals(network)) return;
        }
        throw new IllegalArgumentException("Unsupported network for address family");
    }

    private void bitcoin() {
        BitcoinWitnessAddress.Prefix prefix = BitcoinWitnessAddress.Prefix.valueOf(network);
        BitcoinWitnessAddress witness = BitcoinWitnessAddress.decode(prefix, address);
        int bytes = witness.getProgram().length;
        if (witness.getVersion() == 0) {
            result.put("format", bytes == 20 ? "P2WPKH" : "P2WSH");
        } else if (witness.getVersion() == 1 && bytes == 32) {
            result.put("format", "P2TR");
        } else {
            throw new IllegalArgumentException("Unsupported Bitcoin receive program");
        }
        result.put("address", witness.encode());
        if (prefix == BitcoinWitnessAddress.Prefix.TESTNET_OR_SIGNET) warnings.add(SHARED);
    }

    private void ton() {
        requireNetwork("MAINNET", "TESTNET");
        TonPublicAddress.Friendly ton = TonPublicAddress.decodeFriendly(address);
        if (ton.isTestOnly() != network.equals("TESTNET")) {
            throw new IllegalArgumentException("TON test-only flag does not match selected profile");
        }
        result.put("format", "TON_FRIENDLY");
        result.put("address", ton.toFriendly(true));
        result.put("rawAddress", ton.toRaw());
        result.put("bounceable", Boolean.toString(ton.isBounceable()));
        result.put("testOnly", Boolean.toString(ton.isTestOnly()));
    }

    private void evm(boolean xdc) {
        String input = xdc ? XdcAddress.toEvm(address) : address;
        String canonical = EvmAddress.toChecksum(input);
        result.put("address", xdc ? XdcAddress.toXdc(canonical) : canonical);
        result.put("format", xdc ? "XDC" : "EVM");
        if (xdc) result.put("evmAddress", canonical);
        warnings.add(UNBOUND);
        String body = input.substring(2);
        if (body.equals(body.toLowerCase(Locale.ROOT)) || body.equals(body.toUpperCase(Locale.ROOT))) {
            warnings.add("UNIFORM_CASE");
        }
        if (body.matches("0{40}")) warnings.add("ZERO_ADDRESS");
    }

    private void xrp() {
        XrpXAddress.Network expected = XrpXAddress.Network.valueOf(network);
        if (address.startsWith("r")) {
            XrpAddressCreator.decodeClassic(address);
            result.put("format", "XRP_CLASSIC");
            warnings.add(UNBOUND).add("CHECK_DESTINATION_TAG");
            return;
        }
        XrpXAddress x = XrpXAddress.decode(address);
        if (x.getNetwork() != expected) throw new IllegalArgumentException("X-address network mismatch");
        result.put("format", "XRP_X_ADDRESS");
        result.put("classicAddress", x.getClassicAddress());
        if (expected == XrpXAddress.Network.TEST_NETWORK) warnings.add(SHARED);
        if (x.getDestinationTag() == null) {
            warnings.add("CHECK_DESTINATION_TAG");
        } else {
            result.put("destinationTag", x.getDestinationTag().toString());
        }
    }

    private void stellar() {
        requireNetwork("MAINNET", "TESTNET");
        warnings.add(UNBOUND);
        if (address.startsWith("M")) {
            StellarMuxedAddress muxed = StellarMuxedAddress.parse(address);
            result.put("format", "STELLAR_M");
            result.put("baseAccount", muxed.getBaseAccount());
            result.put("muxedId", muxed.getId().toString());
        } else {
            if (!StellarAddressCreator.isValid(address)) throw new IllegalArgumentException("Invalid Stellar account");
            result.put("format", "STELLAR_G");
            warnings.add("CHECK_MEMO");
        }
    }
}
