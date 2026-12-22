package org.consenlabs.tokencore.wallet.transaction;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Properties;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class Erc20TransferTest {
    private static final BigInteger CHAIN = BigInteger.valueOf(84532);

    @Test
    void matchesEthersCalldataAndSignedEnvelope() throws IOException {
        Properties f = fixture();
        String receiver = f.getProperty("receiver");
        BigInteger amount = new BigInteger(f.getProperty("amount"));
        assertEquals(f.getProperty("data"), Erc20Transfer.encodeCalldata(receiver, amount));
        byte[] key = new byte[32];
        key[31] = 2;
        Eip1559Transaction tx = transaction(f.getProperty("token"), receiver, amount);
        TxSignResult signed = tx.sign(CHAIN, key);
        assertEquals(f.getProperty("tx"), signed.getSignedTx());
        assertEquals(f.getProperty("hash"), signed.getTxHash());
        assertThrows(IllegalArgumentException.class, () -> tx.sign(BigInteger.ONE, key));
    }

    @Test
    void rejectsMalformedChecksumZeroAndOverflowBeforeSigning() throws IOException {
        Properties f = fixture();
        String recipient = f.getProperty("receiver");
        assertThrows(IllegalArgumentException.class, () -> Erc20Transfer.encodeCalldata(
                recipient.substring(0, 2) + "c" + recipient.substring(3), BigInteger.ONE));
        assertThrows(IllegalArgumentException.class, () -> transaction(
                "0x0000000000000000000000000000000000000000", recipient, BigInteger.ONE));
        assertThrows(IllegalArgumentException.class, () -> Erc20Transfer.encodeCalldata(recipient, BigInteger.ZERO));
        assertThrows(IllegalArgumentException.class, () -> Erc20Transfer.encodeCalldata(recipient, BigInteger.ONE.shiftLeft(256)));
    }

    private static Eip1559Transaction transaction(String token, String receiver, BigInteger amount) {
        return Erc20Transfer.build(CHAIN, BigInteger.valueOf(11), BigInteger.valueOf(1_000_000_000L),
                BigInteger.valueOf(15_000_000_000L), BigInteger.valueOf(66555), token, receiver, amount);
    }

    private static Properties fixture() throws IOException {
        // Source: ethers 6.16.0; deliberately synthetic token addresses/seed, no provider.
        Properties p = new Properties();
        try (InputStream in = Erc20TransferTest.class.getResourceAsStream("/erc20-reference.properties")) {
            p.load(in);
        }
        return p;
    }
}
