package io.github.runlaideng.tokencore.ton;

import java.math.BigInteger;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

import static io.github.runlaideng.tokencore.ton.TonV4R2Transfer.MAINNET_DEFAULT_WALLET_ID;
import static io.github.runlaideng.tokencore.ton.TonV4R2Transfer.Network.MAINNET;
import static io.github.runlaideng.tokencore.ton.TonV4R2Transfer.Network.TESTNET;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TonV4R2TransferTest {
    // @ton/ton 16.3.0, @ton/core 0.63.1, @ton/crypto 4.0.2; all seeds and addresses are fixtures.
    private static final String SENDER = "0:7e717b30083d51301924ad1dfb35713f66200dfa02af254f2557429dc84c7328";
    private static final String SENDER_FRIENDLY = "EQB-cXswCD1RMBkkrR37NXE_ZiAN-gKvJU8lV0KdyExzKHQW";
    private static final String RECIPIENT = "0:1111111111111111111111111111111111111111111111111111111111111111";
    private static final String RECIPIENT_FRIENDLY = "EQAREREREREREREREREREREREREREREREREREREREREREeYT";
    private static final String TEST_RECIPIENT = "kQAREREREREREREREREREREREREREREREREREREREREREV2Z";
    private static final BigInteger AMOUNT = BigInteger.valueOf(1_234_567_890_123L);
    private static final long EXPIRY = 1_900_000_000L;
    private static final long ID = MAINNET_DEFAULT_WALLET_ID;

    @Test
    void derivesAddressAndMatchesOfficialSdkPaymentWireAndNormalizedHash() {
        byte[] seed = seed(31);
        assertEquals(SENDER, TonV4R2Transfer.deriveAddress(ID, seed));
        assertEquals(SENDER_FRIENDLY, TonV4R2Transfer.deriveFriendlyAddress(MAINNET, ID, seed, true));
        TonV4R2Transfer.Signed output = nativeTransfer(RECIPIENT_FRIENDLY).sign(seed);
        assertEquals("te6cckEBAgEArAAB4YgA/OL2YBB6omAySVo79mrifsxAG/QFXkqeSq6FO5CY5lAA9yew8"
                + "jqnEZTYd9SP+zM/kGqBz3DSLVZvqw9FlpkoPijDegTu5oxqw3T9fD+YypEQwjFGRPoyKmk"
                + "qC9yGmJiwOU1NGLuJ/ZgAAAAAOAAMAQBsYgAIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIi"
                + "IiIiLAI+4/YJlgAAAAAAAAAAAAAAAAAAF+nbA==", output.getBocBase64());
        assertEquals("aGUFHONtqYZOVXdAV00ktcKPVTz5czNvD2I1+oBUvww=", output.getNormalizedMessageHashBase64());
        assertEquals(output.getBocBase64(), nativeTransfer(RECIPIENT).sign(seed).getBocBase64());
        assertArrayEquals(seed(31), seed);
    }

    @Test
    void rejectsBadChecksumNetworkBounceOrSigner() {
        assertThrows(IllegalArgumentException.class, () -> nativeTransfer(TEST_RECIPIENT));
        assertThrows(IllegalArgumentException.class, () -> nativeTransfer(RECIPIENT_FRIENDLY.substring(0, 47) + "A"));
        assertThrows(IllegalArgumentException.class, () -> nativeTransfer(RECIPIENT.replace("0:", "-1:")));
        assertThrows(IllegalArgumentException.class, () -> nativeTransfer(RECIPIENT).sign(seed(32)));
        assertThrows(IllegalArgumentException.class, () -> nativeTransfer(RECIPIENT).sign(new byte[31]));
        assertThrows(IllegalArgumentException.class, () -> new TonV4R2Transfer(
                MAINNET, ID, SENDER, RECIPIENT_FRIENDLY, AMOUNT, 7, EXPIRY, false));
        assertThrows(IllegalArgumentException.class, () -> new TonV4R2Transfer(
                TESTNET, ID, SENDER_FRIENDLY, TEST_RECIPIENT, AMOUNT, 7, EXPIRY, true));
        assertNotEquals(SENDER, TonV4R2Transfer.deriveAddress(ID + 1, seed(31)));
    }

    @Test
    void rejectsUnsupportedStateAndOutOfRangeFields() {
        assertThrows(IllegalArgumentException.class, () -> new TonV4R2Transfer(
                MAINNET, ID, SENDER, RECIPIENT, AMOUNT, 0, EXPIRY, true));
        assertThrows(IllegalArgumentException.class, () -> new TonV4R2Transfer(
                MAINNET, ID, SENDER, RECIPIENT, AMOUNT, 7, 0x1_0000_0000L, true));
        assertThrows(IllegalArgumentException.class, () -> new TonV4R2Transfer(
                MAINNET, ID, SENDER, RECIPIENT, BigInteger.ONE.shiftLeft(120), 7, EXPIRY, true));
        assertThrows(IllegalArgumentException.class, () -> new TonV4R2Transfer(
                MAINNET, ID, SENDER, RECIPIENT, BigInteger.ZERO, 7, EXPIRY, true));
    }

    private static TonV4R2Transfer nativeTransfer(String recipient) {
        return new TonV4R2Transfer(MAINNET, ID, SENDER, recipient, AMOUNT, 7, EXPIRY, true);
    }

    private static byte[] seed(int fill) {
        byte[] seed = new byte[32];
        Arrays.fill(seed, (byte) fill);
        return seed;
    }
}
