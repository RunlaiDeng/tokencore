package org.consenlabs.tokencore.wallet.transaction;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Base64;
import java.util.Properties;
import org.consenlabs.tokencore.wallet.address.NearAddressCreator;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NearTransferTest {
    private static final BigInteger NONCE = new BigInteger("9007199254741001");
    private static final BigInteger AMOUNT = new BigInteger("20000000000000000000000001");

    @Test
    void matchesNearSdkImplicitAccountAndBorsh() throws IOException {
        Properties p = fixture("ed25519");
        byte[] seed = seed(21);
        assertEquals(p.getProperty("sender"), new NearAddressCreator().fromPrivateKey(seed));
        assertEquals(p.getProperty("accessKey"), NearTransfer.ed25519AccessKey(seed));
        NearTransfer.Signed signed = transfer(p, AMOUNT).signEd25519(seed);
        assertEquals(p.getProperty("signedBase64"), signed.getTransactionBase64());
        assertEquals(p.getProperty("txHash"), signed.getTransactionHash());
    }

    @Test
    void validatesNearSdkMldsa65AndRejectsTamperedPayment() throws IOException {
        Properties p = fixture("mldsa65");
        byte[] seed = seed(22);
        assertEquals(p.getProperty("accessKey"), NearTransfer.mldsa65AccessKey(seed));
        assertArrayEquals(seed(22), seed);
        NearTransfer payment = transfer(p, AMOUNT);
        byte[] reference = Base64.getDecoder().decode(p.getProperty("signature"));
        assertTrue(payment.verifyMldsa65(reference));
        NearTransfer.Signed signed = payment.signMldsa65(seed);
        assertEquals(p.getProperty("txHash"), signed.getTransactionHash());
        assertArrayEquals(seed(22), seed);
        byte[] bytes = Base64.getDecoder().decode(signed.getTransactionBase64());
        byte[] unsigned = payment.unsignedTransaction();
        assertArrayEquals(unsigned, Arrays.copyOf(bytes, unsigned.length));
        assertEquals(2, bytes[unsigned.length]);
        assertTrue(payment.verifyMldsa65(Arrays.copyOfRange(bytes, unsigned.length + 1, bytes.length)));
        assertFalse(transfer(p, AMOUNT.add(BigInteger.ONE)).verifyMldsa65(reference));
        reference[17] ^= 1;
        assertFalse(payment.verifyMldsa65(reference));
        assertThrows(IllegalArgumentException.class, () -> payment.signMldsa65(seed(23)));
        assertThrows(IllegalArgumentException.class, () -> payment.signEd25519(seed));
    }

    @Test
    void rejectsWrongSignerInvalidAccountsBlockHashAndAmounts() throws IOException {
        Properties p = fixture("ed25519");
        assertThrows(IllegalArgumentException.class, () -> transfer(p, AMOUNT).signEd25519(seed(22)));
        assertThrows(IllegalArgumentException.class, () -> transfer(p, BigInteger.ONE.shiftLeft(128)));
        assertThrows(IllegalArgumentException.class, () -> new NearTransfer("a..b", p.getProperty("recipient"),
                p.getProperty("accessKey"), NONCE, AMOUNT, p.getProperty("blockHash")));
        assertThrows(IllegalArgumentException.class, () -> new NearTransfer(p.getProperty("sender"),
                p.getProperty("recipient"), p.getProperty("accessKey"), NONCE, AMOUNT, "bad"));
        assertThrows(IllegalArgumentException.class, () -> new NearTransfer(p.getProperty("sender"),
                p.getProperty("recipient"), NearTransfer.ed25519AccessKey(seed(23)), NONCE, AMOUNT,
                p.getProperty("blockHash")));
    }

    private static NearTransfer transfer(Properties p, BigInteger amount) {
        return new NearTransfer(p.getProperty("sender"), p.getProperty("recipient"), p.getProperty("accessKey"),
                NONCE, amount, p.getProperty("blockHash"));
    }

    private static byte[] seed(int b) {
        byte[] value = new byte[32];
        Arrays.fill(value, (byte)b);
        return value;
    }

    private static Properties fixture(String curve) throws IOException {
        // Source: near-api-js 7.5.3, intentionally public synthetic keys/state.
        Properties p = new Properties();
        try (InputStream in = NearTransferTest.class.getResourceAsStream("/near-" + curve + "-reference.properties")) {
            p.load(in);
        }
        return p;
    }
}
