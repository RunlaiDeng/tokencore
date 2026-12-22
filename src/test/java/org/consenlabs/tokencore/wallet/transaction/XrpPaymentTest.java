package org.consenlabs.tokencore.wallet.transaction;

import org.consenlabs.tokencore.wallet.address.XrpAddressCreator;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class XrpPaymentTest {
    // Reference: XRPLF xrpl.js 6.0.0 Wallet.sign; fixture seeds are public and unfunded.
    private static final String FROM = "rK8ZsqAcfkNoFzJQhApwb8Do4GhJ1nFxiy";
    private static final String TO = "rhCbJaTnphB8wuYDT6ksStRPZ1oNEAw8A9";

    @Test
    void derivesClassicAddressAndMatchesReferenceNativePaymentBytes() {
        byte[] seed = new byte[32];
        Arrays.fill(seed, (byte) 1);
        assertEquals(FROM, new XrpAddressCreator().fromPrivateKey(seed));
        TxSignResult result = tx(TO, 1_234_567).sign(seed);
        assertEquals("120000228000000024000000072E0000002A201B075BCD1561400000000012D68768400000000000000C"
                + "7321ED8A88E3DD7409F195FD52DB2D3CBA5D72CA6709BF1D94121BF3748801B40F6F5C7440E3E15D006E0F57A43BC"
                + "63CF79A6F9EA4E9250C8855BB13E0CA10CA8FC0A0A5ED2495C57A6FFF0B48F75CADA6C09B406BCEF701988DB66D072"
                + "5D790B859E6A7008114CE0FBC4E7C8431C6829E5F3E06E91D7D3573F22E83142834CFCB181FE5CE650C60CFC1AFBA28AE589A8C",
                result.getSignedTx());
        assertEquals("5C0C3C872F16FDD20B4F7157E99964DC602B30F696B48BE3F14F80DDDF14E0C0", result.getTxHash());
    }

    @Test
    void rejectsInvalidAddressWrongSeedAndMissingExpiry() {
        assertThrows(IllegalArgumentException.class, () -> tx(TO.substring(0, TO.length() - 1) + "r", 1));
        assertThrows(IllegalArgumentException.class, () -> tx(TO, 0));
        assertThrows(IllegalArgumentException.class, () -> tx(TO, 1).sign(new byte[32]));
        assertThrows(IllegalArgumentException.class,
                () -> new XrpPayment(FROM, TO, 1, 12, 7, 0, null));
    }

    private static XrpPayment tx(String destination, long drops) {
        return new XrpPayment(FROM, destination, drops, 12, 7, 123456789, 42L);
    }
}
