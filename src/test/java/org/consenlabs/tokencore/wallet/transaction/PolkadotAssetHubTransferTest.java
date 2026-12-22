package org.consenlabs.tokencore.wallet.transaction;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Properties;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.PolkadotSs58AddressCreator;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class PolkadotAssetHubTransferTest {
    @Test
    void independentlyMatchesCurrentAssetHubSCALEAndEd25519Reference() throws IOException {
        Properties p = fixture();
        PolkadotAssetHubTransfer transfer = transfer(p, p.getProperty("recipient"));
        byte[] seed = seed(39);
        assertEquals(p.getProperty("sender"), new PolkadotSs58AddressCreator().fromPrivateKey(seed));
        assertEquals(p.getProperty("recipient"), new PolkadotSs58AddressCreator().fromPrivateKey(seed(40)));
        assertEquals(p.getProperty("call"), "0x" + NumericUtil.bytesToHex(transfer.encodeCall()));
        assertEquals(p.getProperty("signPayload"), "0x" + NumericUtil.bytesToHex(transfer.encodeSigningPayload()));
        TxSignResult signed = transfer.sign(seed);
        assertEquals(p.getProperty("extrinsic"), signed.getSignedTx());
        assertEquals(p.getProperty("txHash"), signed.getTxHash());
        assertEquals(Long.parseLong(p.getProperty("height")) + 64, transfer.getExpiryBlock());
        assertArrayEquals(seed(39), seed);
    }

    @Test
    void rejectsUnsupportedRuntimeAndDigestWrongKeySelfTransferAndChecksum() throws IOException {
        Properties p = fixture();
        assertThrows(IllegalArgumentException.class, () -> PolkadotAssetHubTransfer.RuntimePin.verifyObserved(
                "statemint", 2007001, 15, p.getProperty("genesis"), p.getProperty("metadataHash")));
        assertThrows(IllegalArgumentException.class, () -> PolkadotAssetHubTransfer.RuntimePin.verifyObserved(
                "statemint", 2007002, 15, p.getProperty("checkpoint"), p.getProperty("metadataHash")));
        assertThrows(IllegalArgumentException.class, () -> PolkadotAssetHubTransfer.RuntimePin.verifyObserved(
                "statemint", 2007002, 15, p.getProperty("genesis"), p.getProperty("checkpoint")));
        assertThrows(IllegalArgumentException.class, () -> transfer(p, p.getProperty("sender")));
        assertThrows(IllegalArgumentException.class, () -> transfer(p, p.getProperty("recipient")).sign(seed(40)));
        String recipient = p.getProperty("recipient");
        assertThrows(IllegalArgumentException.class, () -> transfer(p, recipient.substring(0, recipient.length()-1) + "1"));
        PolkadotAssetHubTransfer otherRecipient = transfer(p, new PolkadotSs58AddressCreator().fromPrivateKey(seed(41)));
        assertNotEquals(p.getProperty("txHash"), otherRecipient.sign(seed(39)).getTxHash());
    }

    private static PolkadotAssetHubTransfer transfer(Properties p, String recipient) {
        PolkadotAssetHubTransfer.RuntimePin pin = PolkadotAssetHubTransfer.RuntimePin.verifyObserved(
                "statemint", 2007002, 15, p.getProperty("genesis"), p.getProperty("metadataHash"));
        return new PolkadotAssetHubTransfer(pin, p.getProperty("sender"), recipient, new BigInteger(p.getProperty("amount")),
                Long.parseLong(p.getProperty("nonce")), new BigInteger(p.getProperty("tip")),
                Long.parseLong(p.getProperty("height")), p.getProperty("checkpoint"));
    }

    private static byte[] seed(int b) {
        byte[] v = new byte[32];
        Arrays.fill(v,(byte)b);
        return v;
    }

    private static Properties fixture() throws IOException {
        // @polkadot/types 17.0.2 and @polkadot-api/merkleize-metadata 1.3.4, public metadata;
        // the two account seeds and the checkpoint hash in this signature fixture are synthetic.
        Properties p = new Properties();
        try (InputStream in = PolkadotAssetHubTransferTest.class.getResourceAsStream("/dot-reference.properties")) {
            p.load(in);
        }
        return p;
    }
}
