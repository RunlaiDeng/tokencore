package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.bitcoinj.core.Base58;
import org.bitcoinj.core.Sha256Hash;
import org.consenlabs.tokencore.wallet.address.XrpXAddress;
import org.consenlabs.tokencore.wallet.address.XrpXAddress.Network;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class XrpXAddressPaymentTest {
    private static final String FROM = "rK8ZsqAcfkNoFzJQhApwb8Do4GhJ1nFxiy";
    private static final String TO = "rhCbJaTnphB8wuYDT6ksStRPZ1oNEAw8A9";
    private static final String STANDARD = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    private static final String XRP = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

    @Test
    void matchesIndependentSdkEncodingsAndPaymentSignatures() throws Exception {
        try (InputStream fixture = getClass().getResourceAsStream("/xrp-xaddress-reference.json")) {
            assertNotNull(fixture);
            JsonNode vectors = new ObjectMapper().readTree(fixture).get("vectors");
            assertEquals(8, vectors.size());
            for (JsonNode vector : vectors) {
                String address = vector.get("xAddress").asText();
                XrpXAddress decoded = XrpXAddress.decode(address);
                Long tag = vector.get("tag").isNull() ? null : vector.get("tag").longValue();
                Network network = Network.valueOf(vector.get("network").asText());
                assertEquals(TO, decoded.getClassicAddress());
                assertEquals(tag, decoded.getDestinationTag());
                assertEquals(network, decoded.getNetwork());
                assertEquals(address, XrpXAddress.encode(TO, tag, network));

                TxSignResult signed = payment(address, network).sign(fixtureSeed());
                assertEquals(vector.get("transaction").asText(), signed.getSignedTx());
                assertEquals(vector.get("transactionId").asText(), signed.getTxHash());
                assertEquals(new XrpPayment(FROM, TO, 1_234_567, 12, 7, 123456789, tag)
                        .sign(fixtureSeed()).getSignedTx(), signed.getSignedTx());
            }
        }
    }

    @Test
    void requiresMatchingExplicitNetworkWithoutChangingLastLedgerOrAccountRules() {
        String test = XrpXAddress.encode(TO, 42L, Network.TEST_NETWORK);
        String main = XrpXAddress.encode(TO, 42L, Network.MAINNET);
        assertThrows(IllegalArgumentException.class, () -> payment(test, Network.MAINNET));
        assertThrows(IllegalArgumentException.class, () -> payment(main, Network.TEST_NETWORK));
        assertThrows(IllegalArgumentException.class, () -> payment(main, null));
        assertThrows(IllegalArgumentException.class, () -> payment(TO, Network.MAINNET));
        assertThrows(IllegalArgumentException.class,
                () -> payment(XrpXAddress.encode(FROM, 42L, Network.MAINNET), Network.MAINNET));
        assertThrows(IllegalArgumentException.class,
                () -> XrpPayment.toXAddress(FROM, main, Network.MAINNET, 1, 12, 7, 0));
        assertThrows(IllegalArgumentException.class, () -> payment(main, Network.MAINNET).sign(new byte[32]));
    }

    @Test
    void rejectsBadChecksumAlphabetLengthAndNoncanonicalFlags() {
        String valid = XrpXAddress.encode(TO, 42L, Network.MAINNET);
        String absent = XrpXAddress.encode(TO, null, Network.MAINNET);
        assertThrows(IllegalArgumentException.class, () -> XrpXAddress.decode(null));
        assertThrows(IllegalArgumentException.class, () -> XrpXAddress.decode(TO));
        assertThrows(IllegalArgumentException.class, () -> XrpXAddress.decode(valid + "r"));
        assertThrows(IllegalArgumentException.class, () -> XrpXAddress.decode(" " + valid));
        assertThrows(IllegalArgumentException.class, () -> XrpXAddress.decode(valid.substring(0, 46) + "0"));
        char other = valid.endsWith("r") ? 'p' : 'r';
        assertThrows(IllegalArgumentException.class, () -> XrpXAddress.decode(valid.substring(0, 46) + other));
        // Each of these altered payloads has its own valid Base58Check checksum.
        assertThrows(IllegalArgumentException.class, () -> XrpXAddress.decode(modified(valid, 22, 2)));
        assertThrows(IllegalArgumentException.class, () -> XrpXAddress.decode(modified(valid, 30, 1)));
        assertThrows(IllegalArgumentException.class, () -> XrpXAddress.decode(modified(absent, 23, 1)));
        assertThrows(IllegalArgumentException.class, () -> XrpXAddress.decode(modified(valid, 1, 0x47)));
        assertThrows(IllegalArgumentException.class, () -> XrpXAddress.encode(TO, -1L, Network.MAINNET));
        assertThrows(IllegalArgumentException.class, () -> XrpXAddress.encode(TO, 0x100000000L, Network.MAINNET));
        assertThrows(IllegalArgumentException.class, () -> XrpXAddress.encode(TO, 42L, null));
    }

    @Test
    void onlyAdvertisesLocalXAddressSupportForXrp() {
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED,
                ChainCapabilities.describe(ChainType.XRP).get(ChainCapabilities.Feature.XRP_X_ADDRESS));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED,
                ChainCapabilities.describe(ChainType.ETHEREUM).get(ChainCapabilities.Feature.XRP_X_ADDRESS));
    }

    @Test
    void differentiatesDestinationTagZeroFromNoTag() {
        String absent = XrpXAddress.encode(TO, null, Network.MAINNET);
        String zero = XrpXAddress.encode(TO, 0L, Network.MAINNET);
        assertNotEquals(absent, zero);
        assertNull(XrpXAddress.decode(absent).getDestinationTag());
        assertEquals(Long.valueOf(0L), XrpXAddress.decode(zero).getDestinationTag());
        assertNotEquals(payment(absent, Network.MAINNET).sign(fixtureSeed()).getTxHash(),
                payment(zero, Network.MAINNET).sign(fixtureSeed()).getTxHash());
    }

    private static XrpPayment payment(String address, Network network) {
        return XrpPayment.toXAddress(FROM, address, network, 1_234_567, 12, 7, 123456789);
    }

    private static byte[] fixtureSeed() {
        byte[] seed = new byte[32];
        Arrays.fill(seed, (byte) 1);
        return seed;
    }

    private static String modified(String xAddress, int offset, int newByte) {
        byte[] value = Base58.decodeChecked(translate(xAddress, XRP, STANDARD));
        value[offset] = (byte) newByte;
        byte[] checked = Arrays.copyOf(value, value.length + 4);
        System.arraycopy(Sha256Hash.hashTwice(value), 0, checked, value.length, 4);
        return translate(Base58.encode(checked), STANDARD, XRP);
    }

    private static String translate(String input, String from, String to) {
        StringBuilder result = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            result.append(to.charAt(from.indexOf(input.charAt(i))));
        }
        return result.toString();
    }
}
