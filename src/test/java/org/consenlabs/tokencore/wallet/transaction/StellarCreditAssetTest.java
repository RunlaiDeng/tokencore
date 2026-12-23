package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.consenlabs.tokencore.wallet.address.StellarAddressCreator;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class StellarCreditAssetTest {
    private static final StellarPayment.Network TESTNET = StellarPayment.Network.TESTNET;
    private static final StellarPayment.Network PUBLIC = StellarPayment.Network.PUBLIC;
    private static final String SENDER = address(25);
    private static final String RECIPIENT = address(26);
    private static final String ISSUER = address(27);
    private static final long SEQUENCE = 2_000_000_000_000_000_001L;
    private static final long EXPIRY = 1_900_000_000L;

    @Test
    void matchesOfficialPaymentXdrAndNetworkBoundHashIncludingExactIssuerAndAssetCase() throws IOException {
        for (JsonNode v : vectors()) {
            if (!v.get("kind").asText().equals("payment")) continue;
            StellarPayment.Network network = StellarPayment.Network.valueOf(v.get("network").asText());
            byte[] source = seed(25);
            StellarPayment.Signed actual = StellarPayment.issuedAsset(network, v.get("sender").asText(),
                    v.get("recipient").asText(), v.get("code").asText(), v.get("issuer").asText(), number(v, "units"),
                    number(v, "seq"), number(v, "fee"), number(v, "expires"), memo(v)).sign(network, source);
            assertArrayEquals(seed(25), source);
            assertEquals(v.get("xdr").asText(), actual.getEnvelopeXdrBase64(), v.get("label").asText());
            assertEquals(v.get("hash").asText(), actual.getTransactionHashHex(), v.get("label").asText());
        }
    }

    @Test
    void matchesOfficialPositiveTrustlineXdrForBothAssetTypesAndLimitBoundaries() throws IOException {
        for (JsonNode v : vectors()) {
            if (!v.get("kind").asText().equals("trustline")) continue;
            StellarPayment.Network network = StellarPayment.Network.valueOf(v.get("network").asText());
            byte[] source = seed(25);
            StellarPayment.Signed actual = new StellarTrustline(network, v.get("sender").asText(),
                    v.get("code").asText(), v.get("issuer").asText(), number(v, "units"), number(v, "seq"),
                    number(v, "fee"), number(v, "expires"), memo(v)).sign(network, source);
            assertArrayEquals(seed(25), source);
            assertEquals(v.get("xdr").asText(), actual.getEnvelopeXdrBase64(), v.get("label").asText());
            assertEquals(v.get("hash").asText(), actual.getTransactionHashHex(), v.get("label").asText());
        }
    }

    @Test
    void sameLabelDifferentIssuerAndCaseHaveDifferentEnvelopeIdentity() {
        StellarPayment.Signed first = payment(TESTNET, SENDER, RECIPIENT, "USDC", ISSUER, 1).sign(TESTNET, seed(25));
        StellarPayment.Signed second = payment(TESTNET, SENDER, RECIPIENT, "USDC", address(28), 1).sign(TESTNET, seed(25));
        StellarPayment.Signed lower = payment(TESTNET, SENDER, RECIPIENT, "usdc", ISSUER, 1).sign(TESTNET, seed(25));
        StellarPayment.Signed anotherNetwork = payment(PUBLIC, SENDER, RECIPIENT, "USDC", ISSUER, 1).sign(PUBLIC, seed(25));
        assertNotEquals(first.getTransactionHashHex(), second.getTransactionHashHex());
        assertNotEquals(first.getTransactionHashHex(), lower.getTransactionHashHex());
        assertNotEquals(first.getTransactionHashHex(), anotherNetwork.getTransactionHashHex());
        assertNotEquals(new StellarPayment(TESTNET, SENDER, RECIPIENT, 1, SEQUENCE, 109, EXPIRY, null)
                        .sign(TESTNET, seed(25)).getTransactionHashHex(),
                payment(TESTNET, SENDER, RECIPIENT, "XLM", ISSUER, 1).sign(TESTNET, seed(25)).getTransactionHashHex());
    }

    @Test
    void rejectsWrongNetworkAndSignerForBothBuilders() {
        StellarPayment p = payment(TESTNET, SENDER, RECIPIENT, "USDC", ISSUER, 1);
        StellarTrustline t = trustline(TESTNET, SENDER, "USDC", ISSUER, 1);
        assertThrows(IllegalArgumentException.class, () -> p.sign(PUBLIC, seed(25)));
        assertThrows(IllegalArgumentException.class, () -> t.sign(PUBLIC, seed(25)));
        assertThrows(IllegalArgumentException.class, () -> p.sign(TESTNET, seed(26)));
        assertThrows(IllegalArgumentException.class, () -> t.sign(TESTNET, seed(26)));
        assertThrows(IllegalArgumentException.class, () -> t.sign(TESTNET, new byte[31]));
    }

    @Test
    void rejectsMalformedAssetsAndIssuerMintBurnPathsOrZeroTrustlineRemoval() {
        for (String code : new String[]{null, "", "A B", " USDC", "A-1", "中", "USDC\0", "ABCDEFGHIJKLM"}) {
            assertThrows(IllegalArgumentException.class, () -> payment(TESTNET, SENDER, RECIPIENT, code, ISSUER, 1));
            assertThrows(IllegalArgumentException.class, () -> trustline(TESTNET, SENDER, code, ISSUER, 1));
        }
        for (String issuer : new String[]{null, "", ISSUER.substring(0, ISSUER.length() - 1) + "A", ISSUER.toLowerCase(java.util.Locale.ROOT), "M" + ISSUER.substring(1)}) {
            assertThrows(IllegalArgumentException.class, () -> payment(TESTNET, SENDER, RECIPIENT, "USDC", issuer, 1));
            assertThrows(IllegalArgumentException.class, () -> trustline(TESTNET, SENDER, "USDC", issuer, 1));
        }
        assertThrows(IllegalArgumentException.class, () -> payment(TESTNET, ISSUER, RECIPIENT, "USDC", ISSUER, 1));
        assertThrows(IllegalArgumentException.class, () -> payment(TESTNET, SENDER, ISSUER, "USDC", ISSUER, 1));
        assertThrows(IllegalArgumentException.class, () -> payment(TESTNET, SENDER, SENDER, "USDC", ISSUER, 1));
        assertThrows(IllegalArgumentException.class, () -> trustline(TESTNET, ISSUER, "USDC", ISSUER, 1));
        assertThrows(IllegalArgumentException.class, () -> payment(TESTNET, SENDER, RECIPIENT, "USDC", ISSUER, 0));
        assertThrows(IllegalArgumentException.class, () -> trustline(TESTNET, SENDER, "USDC", ISSUER, 0));
        assertThrows(IllegalArgumentException.class, () -> trustline(TESTNET, SENDER, "USDC", ISSUER, -1));
        assertThrows(IllegalArgumentException.class, () -> new StellarTrustline(TESTNET, SENDER, "USDC", ISSUER,
                1, SEQUENCE, 99, EXPIRY, null));
        assertThrows(IllegalArgumentException.class, () -> new StellarTrustline(TESTNET, SENDER, "USDC", ISSUER,
                1, SEQUENCE, 109, 0, null));
        assertThrows(IllegalArgumentException.class, () -> new StellarTrustline(TESTNET, SENDER, "USDC", ISSUER,
                1, SEQUENCE, 109, EXPIRY, BigInteger.ONE.shiftLeft(64)));
    }

    @Test
    void reportsOnlyLocalStellarCreditCapabilitiesNotRpc() {
        java.util.Map<ChainCapabilities.Feature, ChainCapabilities.Level> c = ChainCapabilities.describe(ChainType.STELLAR);
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED, c.get(ChainCapabilities.Feature.TOKEN_TRANSFER));
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED, c.get(ChainCapabilities.Feature.TRUSTLINE_SETUP));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, c.get(ChainCapabilities.Feature.RPC_BROADCAST));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.XRP)
                .get(ChainCapabilities.Feature.TRUSTLINE_SETUP));
    }

    private static StellarPayment payment(StellarPayment.Network network, String sender, String recipient,
            String code, String issuer, long amount) {
        return StellarPayment.issuedAsset(network, sender, recipient, code, issuer, amount, SEQUENCE, 109, EXPIRY, null);
    }

    private static StellarTrustline trustline(StellarPayment.Network network, String holder, String code,
            String issuer, long limit) {
        return new StellarTrustline(network, holder, code, issuer, limit, SEQUENCE, 109, EXPIRY, null);
    }

    private static long number(JsonNode v, String key) { return Long.parseLong(v.get(key).asText()); }
    private static BigInteger memo(JsonNode v) {
        return v.get("memo").isNull() ? null : new BigInteger(v.get("memo").asText());
    }
    private static byte[] seed(int b) {
        byte[] value = new byte[32];
        Arrays.fill(value, (byte)b);
        return value;
    }
    private static String address(int b) { return new StellarAddressCreator().fromPrivateKey(seed(b)); }
    private static JsonNode vectors() throws IOException {
        try (InputStream input = StellarCreditAssetTest.class.getResourceAsStream("/stellar-credit-reference.json")) {
            assertNotNull(input, "public oracle fixture missing");
            return new ObjectMapper().readTree(input);
        }
    }
}
