package org.consenlabs.tokencore.wallet.address;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.model.TokenException;
import org.consenlabs.tokencore.wallet.validators.ETHAddressValidator;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Locale;

import static org.junit.jupiter.api.Assertions.*;

class XdcAddressTest {
    // Official pair: https://docs.xdc.network/api/#address-format
    private static final String BODY = "71C7656EC7ab88b098defB751B7401B5f6d8976F";
    private static final String EVM = "0x" + BODY;
    private static final String XDC = "xdc" + BODY;

    @Test
    void officialPairConvertsBothWaysWithoutChangingCase() {
        assertEquals(EVM, XdcAddress.toEvm(XDC));
        assertEquals(XDC, XdcAddress.toXdc(EVM));
        assertEquals(EVM, XdcAddress.toEvm(EVM));
        assertEquals(XDC, XdcAddress.toXdc(XDC));
        assertEquals("0x" + BODY.toUpperCase(Locale.ROOT),
                XdcAddress.toEvm("xdc" + BODY.toUpperCase(Locale.ROOT)));
        assertEquals("xdc" + BODY.toLowerCase(Locale.ROOT),
                XdcAddress.toXdc("0x" + BODY.toLowerCase(Locale.ROOT)));
    }

    @Test
    void publicFormatsDecodeToSameBytesAndEncodeLowercase() {
        byte[] expected = NumericUtil.hexToBytes("71c7656ec7ab88b098defb751b7401b5f6d8976f");
        assertArrayEquals(expected, XdcAddress.decode(XDC));
        assertArrayEquals(expected, XdcAddress.decode(EVM));
        assertEquals(XDC.toLowerCase(Locale.ROOT), XdcAddress.encodeXdc(expected));
        assertEquals(EVM.toLowerCase(Locale.ROOT), XdcAddress.encodeEvm(expected));
        byte[] allBits = NumericUtil.hexToBytes("00010203040506070809fafbfcfdfeff7f808182");
        assertEquals("xdc00010203040506070809fafbfcfdfeff7f808182", XdcAddress.encodeXdc(allBits));
        assertArrayEquals(allBits, XdcAddress.decode(XdcAddress.encodeEvm(allBits)));
        assertEquals("0x0000000000000000000000000000000000000000", XdcAddress.encodeEvm(new byte[20]));
    }

    @Test
    void legacyEvmValidatorRetainsItsOriginalPrefixAndChecksumPolicy() {
        assertDoesNotThrow(() -> new ETHAddressValidator(EVM).validate());
        assertDoesNotThrow(() -> new ETHAddressValidator(BODY).validate());
        assertThrows(TokenException.class, () -> new ETHAddressValidator(XDC).validate());
        String notChecksummed = "0x71c7656EC7ab88b098defB751B7401B5f6d8976F";
        assertThrows(TokenException.class, () -> new ETHAddressValidator(notChecksummed).validate());
        // The converter preserves case instead of implicitly validating or repairing it.
        assertEquals("xdc" + notChecksummed.substring(2), XdcAddress.toXdc(notChecksummed));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {
            XDC + "0", "xdc71C7656EC7ab88b098defB751B7401B5f6d8976",
            "xdcG1C7656EC7ab88b098defB751B7401B5f6d8976F", "xdc７1C7656EC7ab88b098defB751B7401B5f6d8976F",
            " " + XDC, XDC + "\n", "xdc0x" + BODY, "0xxdc" + BODY,
            "XDC" + BODY, "0X" + BODY, BODY, "eth" + BODY
    })
    void refusesUnexpectedPrefixLengthAndNonAscii(String invalid) {
        assertThrows(IllegalArgumentException.class, () -> XdcAddress.decode(invalid));
        assertThrows(IllegalArgumentException.class, () -> XdcAddress.toXdc(invalid));
        assertThrows(IllegalArgumentException.class, () -> XdcAddress.toEvm(invalid));
    }

    @Test
    void byteEncodersRequireExactlyTwentyBytes() {
        for (byte[] invalid : new byte[][] { null, new byte[0], new byte[19], new byte[21] }) {
            assertThrows(IllegalArgumentException.class, () -> XdcAddress.encodeXdc(invalid));
            assertThrows(IllegalArgumentException.class, () -> XdcAddress.encodeEvm(invalid));
        }
    }
}
