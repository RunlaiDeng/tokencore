package org.consenlabs.tokencore.wallet.transaction;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Properties;
import org.consenlabs.tokencore.wallet.address.StellarAddressCreator;
import org.junit.jupiter.api.Test;

import static org.consenlabs.tokencore.wallet.transaction.StellarPayment.Network.PUBLIC;
import static org.consenlabs.tokencore.wallet.transaction.StellarPayment.Network.TESTNET;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class StellarPaymentTest {
    private static final long AMOUNT = 12_345_670_000_001L;
    private static final long SEQUENCE = 2_000_000_000_000_000_001L;
    private static final long EXPIRY = 1_900_000_000L;
    private static final BigInteger MEMO = new BigInteger("18446744073709551613");

    @Test
    void matchesStellarFoundationSdkXdrAndHash() throws IOException {
        Properties f = fixture();
        String sender = f.getProperty("sender");
        String recipient = f.getProperty("recipient");
        assertEquals(sender, new StellarAddressCreator().fromPrivateKey(seed(25)));
        StellarPayment payment = new StellarPayment(TESTNET, sender, recipient, AMOUNT, SEQUENCE, 109, EXPIRY, MEMO);
        StellarPayment.Signed signed = payment.sign(TESTNET, seed(25));
        assertEquals(f.getProperty("xdr"), signed.getEnvelopeXdrBase64());
        assertEquals(f.getProperty("hash"), signed.getTransactionHashHex());
        StellarPayment other = new StellarPayment(PUBLIC, sender, recipient, AMOUNT, SEQUENCE, 109, EXPIRY, MEMO);
        assertNotEquals(signed.getTransactionHashHex(), other.sign(PUBLIC, seed(25)).getTransactionHashHex());
    }

    @Test
    void rejectsWrongNetworkAndSignerBadChecksumAndOverflow() throws IOException {
        Properties f = fixture();
        String sender = f.getProperty("sender");
        String recipient = f.getProperty("recipient");
        StellarPayment payment = new StellarPayment(TESTNET, sender, recipient, AMOUNT, SEQUENCE, 109, EXPIRY, MEMO);
        assertThrows(IllegalArgumentException.class, () -> payment.sign(PUBLIC, seed(25)));
        assertThrows(IllegalArgumentException.class, () -> payment.sign(TESTNET, seed(26)));
        assertThrows(IllegalArgumentException.class, () -> new StellarPayment(TESTNET, sender,
                recipient.substring(0, 55) + "A", AMOUNT, SEQUENCE, 109, EXPIRY, MEMO));
        assertThrows(IllegalArgumentException.class, () -> new StellarPayment(TESTNET, sender,
                recipient, 0, SEQUENCE, 109, EXPIRY, MEMO));
        assertThrows(IllegalArgumentException.class, () -> new StellarPayment(TESTNET, sender,
                recipient, AMOUNT, SEQUENCE, 109, EXPIRY, BigInteger.ONE.shiftLeft(64)));
    }

    private static byte[] seed(int b) {
        byte[] value = new byte[32];
        Arrays.fill(value, (byte)b);
        return value;
    }

    private static Properties fixture() throws IOException {
        // Source: @stellar/stellar-sdk 17.5.0, intentionally public synthetic keys.
        Properties p = new Properties();
        try (InputStream in = StellarPaymentTest.class.getResourceAsStream("/stellar-payment-reference.properties")) {
            p.load(in);
        }
        return p;
    }
}
