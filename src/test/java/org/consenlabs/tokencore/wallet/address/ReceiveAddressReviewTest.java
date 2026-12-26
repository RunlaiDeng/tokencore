package org.consenlabs.tokencore.wallet.address;

import java.math.BigInteger;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.*;

class ReceiveAddressReviewTest {
    // BIP350, ERC-55, TON TEP-2, Polkadot-JS and the repository's independent JS SDK fixtures.
    private static final String TAPROOT = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0";
    private static final String CASH = "bitcoincash:qr6m7j9njldwwzlg9v7v53unlr4jkmx6eylep8ekg2";
    private static final String BODY = "5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    private static final String TON = "EQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPrHF";
    private static final String TON_TEST = "0QDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPleK";
    private static final String KUSAMA = "HNZata7iMYWmk5RvZRTiAsSDhV8366zq2YGb3tLH5Upf74F";
    private static final String CLASSIC = "rhCbJaTnphB8wuYDT6ksStRPZ1oNEAw8A9";
    private static final String XRP_ZERO = "X7CVZEg12VpRRQC7Q4haXEkEtncrsp3zAArbDLm7cg8Ntfr";
    private static final String STELLAR = "GBSMGCAV74TNLRFP7DQRE5FDR3LN2BKTASO2JQIDOKUVOW32O5UQSZWQ";
    private static final String SOLANA = "5vftMkHL72JaJG6ExQfGAsT2uGVHpRR7oTNUPMs68Y2N";

    private static Map<String, String> input(String family, String network, String address) {
        Map<String, String> fields = new HashMap<>();
        fields.put("family", family);
        fields.put("network", network);
        fields.put("address", address);
        return fields;
    }

    private static Map<String, String> review(String family, String network, String address) {
        Map<String, String> result = ReceiveAddressReview.review(input(family, network, address));
        assertEquals(family, result.get("family"));
        assertEquals(network, result.get("network"));
        assertNotNull(result.get("format"));
        assertNotNull(result.get("address"));
        assertNotNull(result.get("warnings"));
        return result;
    }

    private static void reject(String family, String network, String address) {
        assertThrows(IllegalArgumentException.class, () -> ReceiveAddressReview.review(input(family, network, address)));
    }

    @Test
    void snapshotCannotBeChangedByCaller() {
        Map<String, String> fields = input("BITCOIN", "MAINNET", TAPROOT);
        Map<String, String> result = ReceiveAddressReview.review(fields);
        fields.clear();
        assertEquals(TAPROOT, result.get("address"));
        assertEquals("P2TR", result.get("format"));
        assertEquals("", result.get("warnings"));
        assertEquals(5, result.size());
        assertThrows(UnsupportedOperationException.class, () -> result.put("address", CASH));
    }

    @Test
    void onlyAcceptsExactBoundedStrings() {
        assertThrows(IllegalArgumentException.class, () -> ReceiveAddressReview.review(null));
        Map<String, String> fields = input("BITCOIN", "MAINNET", TAPROOT);
        fields.put("memo", "0");
        assertThrows(IllegalArgumentException.class, () -> ReceiveAddressReview.review(fields));
        fields.remove("network");
        assertThrows(IllegalArgumentException.class, () -> ReceiveAddressReview.review(fields));
        fields.remove("memo");
        assertThrows(IllegalArgumentException.class, () -> ReceiveAddressReview.review(fields));
        Map<String, String> aliases = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        aliases.put("NETWORK", "MAINNET");
        aliases.putAll(fields);
        assertThrows(IllegalArgumentException.class, () -> ReceiveAddressReview.review(aliases));
        reject("BITCOIN", "MAINNET", null);
        reject("BITCOIN", "", TAPROOT);
        reject("BITCOIN", null, TAPROOT);
        reject(null, "MAINNET", TAPROOT);
        reject("bitcoin", "MAINNET", TAPROOT);
        reject("BITCOIN", "MAINNET", TAPROOT + "\n");
        reject("BITCOIN", "MAINNET", TAPROOT.toUpperCase(Locale.ROOT).replace('K', '\u212A'));
        reject("BITCOIN", "MAINNET", String.join("", java.util.Collections.nCopies(129, "1")));
    }

    @Test
    void checksBitcoinProgramAndPrefixBeyondCodecValidity() {
        Map<String, String> btc = review("BITCOIN", "MAINNET", "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4");
        assertEquals("P2WPKH", btc.get("format"));
        assertEquals("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", btc.get("address"));
        Map<String, String> tb = review("BITCOIN", "TESTNET_OR_SIGNET",
                "tb1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3q0sl5k7");
        assertEquals("P2WSH", tb.get("format"));
        assertEquals("SHARED_NETWORK_PREFIX", tb.get("warnings"));
        reject("BITCOIN", "TESTNET_OR_SIGNET", TAPROOT);
        reject("BITCOIN", "MAINNET", "BC1SW50QGDZ25J"); // Valid v16 witness encoding.
        reject("BITCOIN", "MAINNET", "bc1pw508d6qejxtdg4y5r3zarvary0c5xw7kw508d6qejxtdg4y5r3zarvary0c5xw7kt5nd6y");
        reject("BITCOIN", "MAINNET", CASH);
        Map<String, String> bch = review("BCH", "MAINNET", CASH.toUpperCase(Locale.ROOT));
        assertEquals("P2PKH", bch.get("format"));
        assertEquals(CASH, bch.get("address"));
        reject("BCH", "TESTNET", CASH);
        reject("BCH", "MAINNET", CASH.substring(CASH.indexOf(':') + 1));
        reject("BCH", "MAINNET", TAPROOT);
    }

    @Test
    void keepsTonNetworkAndBounceFlagsAndNormalizesOnlyAlphabet() {
        Map<String, String> main = review("TON", "MAINNET", TON.replace('-', '+'));
        assertEquals(TON, main.get("address"));
        assertEquals("true", main.get("bounceable"));
        assertEquals("false", main.get("testOnly"));
        Map<String, String> test = review("TON", "TESTNET", TON_TEST);
        assertEquals("false", test.get("bounceable"));
        assertEquals("true", test.get("testOnly"));
        assertEquals("0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e", test.get("rawAddress"));
        assertEquals(main.get("rawAddress"), test.get("rawAddress"));
        reject("TON", "TESTNET", TON);
        reject("TON", "MAINNET", TON_TEST);
        reject("TON", "MAINNET", main.get("rawAddress"));
    }

    @Test
    void appliesChecksumAcrossBothXdcRepresentationsWithoutGuessingAChain() {
        Map<String, String> evm = review("EVM", "1", "0x" + BODY.toLowerCase(Locale.ROOT));
        assertEquals("0x" + BODY, evm.get("address"));
        assertEquals("NETWORK_NOT_ENCODED,UNIFORM_CASE", evm.get("warnings"));
        Map<String, String> xdc = review("XDC", "50", "xdc" + BODY);
        assertEquals("0x" + BODY, xdc.get("evmAddress"));
        assertEquals("xdc" + BODY, xdc.get("address"));
        assertEquals("NETWORK_NOT_ENCODED", xdc.get("warnings"));
        assertEquals(xdc, review("XDC", "50", "0x" + BODY));
        reject("EVM", "50", "xdc" + BODY);
        reject("XDC", "1", "0x" + BODY);
        reject("EVM", "1", "0x" + BODY.replaceFirst("a", "A"));
        reject("XDC", "51", "xdc" + BODY.replaceFirst("a", "A"));
        assertTrue(review("EVM", "1", "0x0000000000000000000000000000000000000000")
                .get("warnings").contains("ZERO_ADDRESS"));
        BigInteger over = BigInteger.ONE.shiftLeft(256);
        review("EVM", over.subtract(BigInteger.ONE).toString(), "0x" + BODY);
        reject("EVM", over.toString(), "0x" + BODY);
    }

    @ParameterizedTest
    @ValueSource(strings = {"0", "01", "+1", "1 ", "0x1", "-1", "1e3", "MAINNET"})
    void rejectsNoncanonicalEvmChainIds(String network) {
        reject("EVM", network, "0x" + BODY);
    }

    @Test
    void verifiesSs58FormatWithoutPrefixSubstitution() {
        Map<String, String> result = review("SS58", "2", KUSAMA);
        assertEquals(KUSAMA, result.get("address"));
        assertEquals("SHARED_NETWORK_PREFIX", result.get("warnings"));
        for (String other : new String[]{"0", "02", "42", "46", "47", "16384"}) {
            reject("SS58", other, KUSAMA);
        }
        reject("SS58", "2", KUSAMA.replace('Z', '0'));
    }

    @Test
    void distinguishesAbsentXrpTagFromZeroAndChecksNetwork() {
        Map<String, String> absent = review("XRP", "MAINNET", "X7CVZEg12VpRRQC7Q4haXEkEtncrsphwkeYyXkMX88brCXR");
        assertFalse(absent.containsKey("destinationTag"));
        assertEquals("CHECK_DESTINATION_TAG", absent.get("warnings"));
        Map<String, String> zero = review("XRP", "MAINNET", XRP_ZERO);
        assertEquals("0", zero.get("destinationTag"));
        assertEquals(CLASSIC, zero.get("classicAddress"));
        assertEquals(XRP_ZERO, zero.get("address"));
        assertEquals("", zero.get("warnings"));
        assertEquals("4294967295", review("XRP", "TEST_NETWORK",
                "T7bryMqiSS2SivSngw81REWwMX3oYb11aPReT8tk7YVdrYh").get("destinationTag"));
        assertEquals("NETWORK_NOT_ENCODED,CHECK_DESTINATION_TAG", review("XRP", "MAINNET", CLASSIC).get("warnings"));
        reject("XRP", "TEST_NETWORK", XRP_ZERO);
        reject("XRP", "TESTNET", CLASSIC);
        reject("XRP", "MAINNET", CLASSIC.replace('C', 'D'));
    }

    @ParameterizedTest
    @CsvSource({
        "MBSMGCAV74TNLRFP7DQRE5FDR3LN2BKTASO2JQIDOKUVOW32O5UQSAAAAAAAAAAAAAO6M,0",
        "MBSMGCAV74TNLRFP7DQRE5FDR3LN2BKTASO2JQIDOKUVOW32O5UQT77777777777776EA,18446744073709551615"
    })
    void preservesStellarRoutingWithoutSignedOrFloatingPointConversion(String address, String expected) {
        Map<String, String> muxed = review("STELLAR", "TESTNET", address);
        assertEquals(STELLAR, muxed.get("baseAccount"));
        assertEquals(expected, muxed.get("muxedId"));
        assertEquals(address, muxed.get("address"));
        assertEquals("NETWORK_NOT_ENCODED", muxed.get("warnings"));
        assertEquals("NETWORK_NOT_ENCODED,CHECK_MEMO", review("STELLAR", "MAINNET", STELLAR).get("warnings"));
        reject("STELLAR", "DEVNET", address);
        reject("STELLAR", "TESTNET", address.replace('B', 'C'));
    }

    @Test
    void distinguishesSolanaAddressSyntaxFromNetworkOrAccountState() {
        Map<String, String> result = review("SOLANA", "DEVNET", SOLANA);
        assertEquals("BASE58_32", result.get("format"));
        assertEquals("NETWORK_NOT_ENCODED,NO_CHECKSUM", result.get("warnings"));
        assertTrue(review("SOLANA", "MAINNET", "11111111111111111111111111111111")
                .get("warnings").contains("SYSTEM_PROGRAM"));
        reject("SOLANA", "UNKNOWN", SOLANA);
        reject("SOLANA", "MAINNET", SOLANA.replace('v', '0'));
    }
}
