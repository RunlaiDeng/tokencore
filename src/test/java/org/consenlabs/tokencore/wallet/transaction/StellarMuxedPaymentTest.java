package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Locale;
import org.consenlabs.tokencore.wallet.address.StellarAddressCreator;
import org.consenlabs.tokencore.wallet.address.StellarMuxedAddress;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.junit.jupiter.api.Test;

import static org.consenlabs.tokencore.wallet.transaction.StellarPayment.Network.PUBLIC;
import static org.consenlabs.tokencore.wallet.transaction.StellarPayment.Network.TESTNET;
import static org.junit.jupiter.api.Assertions.*;

class StellarMuxedPaymentTest {
    private static final String SENDER = address(25);
    private static final String BASE = address(26);
    private static final String ISSUER = address(27);
    private static final BigInteger MAX_ID = BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);
    private static final long SEQUENCE = 2_000_000_000_000_000_001L;
    private static final long EXPIRY = 1_900_000_000L;

    @Test
    void matchesFiveOfficialSdkEnvelopesAndHashesForBothPaymentTypesAndNetworks() throws IOException {
        try (InputStream in = StellarMuxedPaymentTest.class.getResourceAsStream("/stellar-muxed-payment-reference.json")) {
            assertNotNull(in, "public synthetic oracle fixture");
            JsonNode rows = new ObjectMapper().readTree(in);
            assertEquals(5, rows.size());
            for (JsonNode row : rows) {
                String label = row.path("label").asText();
                String destination = row.path("recipient").asText();
                StellarMuxedAddress parsed = StellarMuxedAddress.parse(destination);
                assertEquals(row.path("base").asText(), parsed.getBaseAccount(), label);
                assertEquals(new BigInteger(row.path("id").asText()), parsed.getId(), label);
                assertEquals(destination, StellarMuxedAddress.of(parsed.getBaseAccount(), parsed.getId()).getAddress(), label);
                StellarPayment.Network network = StellarPayment.Network.valueOf(row.path("network").asText());
                long units = value(row, "units"), seq = value(row, "sequence");
                long fee = value(row, "fee"), exp = value(row, "expires");
                assertEquals(SENDER, row.path("sender").asText(), label);
                StellarPayment payment = row.path("code").isNull()
                        ? StellarPayment.nativeToMuxed(network, SENDER, destination, units, seq, fee, exp)
                        : StellarPayment.issuedAssetToMuxed(network, SENDER, destination, row.path("code").asText(),
                                row.path("issuer").asText(), units, seq, fee, exp);
                byte[] publicFixtureSeed = seed(25);
                StellarPayment.Signed signed = payment.sign(network, publicFixtureSeed);
                assertEquals(row.path("xdr").asText(), signed.getEnvelopeXdrBase64(), label);
                assertEquals(row.path("hash").asText(), signed.getTransactionHashHex(), label);
                assertArrayEquals(seed(25), publicFixtureSeed, label);
            }
        }
    }

    @Test
    void keepsZeroAndMaximumRoutingIdsDistinctFromTheBaseAccount() {
        StellarMuxedAddress zero = StellarMuxedAddress.of(BASE, BigInteger.ZERO);
        StellarMuxedAddress max = StellarMuxedAddress.of(BASE, MAX_ID);
        assertEquals(BigInteger.ZERO, StellarMuxedAddress.parse(zero.getAddress()).getId());
        assertEquals(MAX_ID, StellarMuxedAddress.parse(max.getAddress()).getId());
        assertEquals(BASE, max.getBaseAccount());
        StellarPayment.Signed plain = new StellarPayment(TESTNET, SENDER, BASE, 1, SEQUENCE, 109, EXPIRY, null)
                .sign(TESTNET, seed(25));
        assertNotEquals(plain.getTransactionHashHex(), nativePayment(zero.getAddress()).sign(TESTNET, seed(25)).getTransactionHashHex());
        assertNotEquals(nativePayment(zero.getAddress()).sign(TESTNET, seed(25)).getTransactionHashHex(),
                nativePayment(max.getAddress()).sign(TESTNET, seed(25)).getTransactionHashHex());
    }

    @Test
    void rejectsNoncanonicalChecksumsPaddingOtherAddressTypesAndOutOfRangeIds() {
        String valid = mux(BASE);
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        int last = alphabet.indexOf(valid.charAt(68));
        assertEquals(0, last & 1);
        String unusedBit = valid.substring(0, 68) + alphabet.charAt(last ^ 1);
        int checksum = alphabet.indexOf(valid.charAt(67));
        String badChecksum = valid.substring(0, 67) + alphabet.charAt(checksum ^ 1) + valid.charAt(68);
        for (String bad : new String[]{null, "", BASE, valid.toLowerCase(Locale.ROOT), " " + valid,
                valid + "\n", valid + "A", valid.substring(0, 68), badChecksum, unusedBit, "W" + valid.substring(1)}) {
            assertThrows(IllegalArgumentException.class, () -> StellarMuxedAddress.parse(bad));
            assertThrows(IllegalArgumentException.class, () -> nativePayment(bad));
            assertThrows(IllegalArgumentException.class, () -> issuedPayment(SENDER, bad, ISSUER));
        }
        for (BigInteger id : new BigInteger[]{null, BigInteger.valueOf(-1), MAX_ID.add(BigInteger.ONE)}) {
            assertThrows(IllegalArgumentException.class, () -> StellarMuxedAddress.of(BASE, id));
        }
        assertThrows(IllegalArgumentException.class, () -> StellarMuxedAddress.of(valid, BigInteger.ZERO));
    }

    @Test
    void keepsLegacyAndIssuerGOnlyAndDistinctByUnderlyingAccount() {
        String destination = mux(BASE);
        assertThrows(IllegalArgumentException.class, () -> new StellarPayment(TESTNET, SENDER,
                destination, 1, SEQUENCE, 109, EXPIRY, BigInteger.ONE));
        assertThrows(IllegalArgumentException.class, () -> StellarPayment.issuedAsset(TESTNET, SENDER,
                destination, "USDC", ISSUER, 1, SEQUENCE, 109, EXPIRY, null));
        assertThrows(IllegalArgumentException.class, () -> StellarPayment.nativeToMuxed(TESTNET, mux(SENDER),
                destination, 1, SEQUENCE, 109, EXPIRY));
        assertThrows(IllegalArgumentException.class, () -> issuedPayment(SENDER, mux(ISSUER), ISSUER));
        assertThrows(IllegalArgumentException.class, () -> issuedPayment(ISSUER, destination, ISSUER));
        assertThrows(IllegalArgumentException.class, () -> issuedPayment(SENDER, mux(SENDER), ISSUER));
        assertThrows(IllegalArgumentException.class, () -> issuedPayment(SENDER, destination, mux(ISSUER)));
        assertThrows(IllegalArgumentException.class, () -> new StellarTrustline(TESTNET, destination,
                "USDC", ISSUER, 1, SEQUENCE, 109, EXPIRY, null));
    }

    @Test
    void preservesNetworkSignerAndNumericalChecksAndReportsOnlyOfflineCapability() {
        String destination = mux(BASE);
        StellarPayment payment = nativePayment(destination);
        assertThrows(IllegalArgumentException.class, () -> payment.sign(PUBLIC, seed(25)));
        assertThrows(IllegalArgumentException.class, () -> payment.sign(TESTNET, seed(26)));
        assertThrows(IllegalArgumentException.class, () -> StellarPayment.nativeToMuxed(TESTNET, SENDER,
                destination, 0, SEQUENCE, 109, EXPIRY));
        assertThrows(IllegalArgumentException.class, () -> StellarPayment.nativeToMuxed(TESTNET, SENDER,
                destination, 1, 0, 109, EXPIRY));
        assertThrows(IllegalArgumentException.class, () -> StellarPayment.nativeToMuxed(TESTNET, SENDER,
                destination, 1, SEQUENCE, 0x1_0000_0000L, EXPIRY));
        assertThrows(IllegalArgumentException.class, () -> StellarPayment.nativeToMuxed(TESTNET, SENDER,
                destination, 1, SEQUENCE, 109, 0));
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED, ChainCapabilities.describe(ChainType.STELLAR)
                .get(ChainCapabilities.Feature.STELLAR_MUXED_RECIPIENT));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.STELLAR)
                .get(ChainCapabilities.Feature.RPC_BROADCAST));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.XRP)
                .get(ChainCapabilities.Feature.STELLAR_MUXED_RECIPIENT));
    }

    private static long value(JsonNode row, String name) { return Long.parseLong(row.path(name).asText()); }
    private static String mux(String base) { return StellarMuxedAddress.of(base, MAX_ID).getAddress(); }
    private static String address(int b) { return new StellarAddressCreator().fromPrivateKey(seed(b)); }

    private static byte[] seed(int b) {
        byte[] value = new byte[32];
        Arrays.fill(value, (byte) b);
        return value;
    }

    private static StellarPayment nativePayment(String recipient) {
        return StellarPayment.nativeToMuxed(TESTNET, SENDER, recipient, 1, SEQUENCE, 109, EXPIRY);
    }

    private static StellarPayment issuedPayment(String sender, String recipient, String issuer) {
        return StellarPayment.issuedAssetToMuxed(TESTNET, sender, recipient, "USDC", issuer, 1, SEQUENCE, 109, EXPIRY);
    }
}
