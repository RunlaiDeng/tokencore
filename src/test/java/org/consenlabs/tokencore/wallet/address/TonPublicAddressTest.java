package org.consenlabs.tokencore.wallet.address;

import java.util.Locale;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

public final class TonPublicAddressTest {
    private static final String MASTER = "-1:538fa7cc24ff8eaa101d84a5f1ab7e832fe1d84b309cdfef4ee94373aac80f7d";
    private static final String BASE = "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e";
    // Masterchain bounceable is documented in TON Fift §6.2. The other masterchain
    // flags were independently encoded using Python binascii.crc_hqx with initial 0.
    private static final String[][] VECTORS = {
        {"Ef9Tj6fMJP-OqhAdhKXxq36DL-HYSzCc3-9O6UNzqsgPfYFX", "Uf9Tj6fMJP-OqhAdhKXxq36DL-HYSzCc3-9O6UNzqsgPfdyS",
         "kf9Tj6fMJP-OqhAdhKXxq36DL-HYSzCc3-9O6UNzqsgPfTrd", "0f9Tj6fMJP-OqhAdhKXxq36DL-HYSzCc3-9O6UNzqsgPfWcY"},
        {"EQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPrHF", "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
         "kQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPgpP", "0QDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPleK"}
    };

    @Test public void matchesPublishedAndIndependentVectorsInBothAlphabets() {
        for (int chain = 0; chain < VECTORS.length; chain++) {
            String raw = chain == 0 ? MASTER : BASE;
            for (int flag = 0; flag < VECTORS[chain].length; flag++) {
                boolean bounceable = (flag & 1) == 0;
                boolean testOnly = (flag & 2) != 0;
                String url = VECTORS[chain][flag];
                String standard = url.replace('-', '+').replace('_', '/');
                assertEquals(url, TonPublicAddress.encodeFriendly(raw, bounceable, testOnly, true));
                assertEquals(standard, TonPublicAddress.encodeFriendly(raw, bounceable, testOnly, false));
                for (String text : new String[]{url, standard}) {
                    TonPublicAddress.Friendly parsed = TonPublicAddress.decodeFriendly(text);
                    assertEquals(chain == 0 ? -1 : 0, parsed.workchain());
                    assertEquals(raw, parsed.toRaw());
                    assertEquals(raw.substring(raw.indexOf(':') + 1), parsed.accountHex());
                    assertEquals(bounceable, parsed.isBounceable());
                    assertEquals(testOnly, parsed.isTestOnly());
                    assertEquals(url, parsed.toFriendly(true));
                    assertEquals(standard, parsed.toFriendly(false));
                }
            }
        }
    }

    @Test public void validatesRawSyntaxWithoutCoercion() {
        assertEquals(MASTER, TonPublicAddress.normalizeRaw(MASTER.toUpperCase(Locale.ROOT)));
        assertEquals(BASE, TonPublicAddress.normalizeRaw(BASE.toUpperCase(Locale.ROOT)));
        for (String bad : new String[]{null, "", " " + MASTER, MASTER + " ", "+0" + BASE.substring(1),
                "-0" + BASE.substring(1), "-01" + MASTER.substring(2), "1" + BASE.substring(1),
                MASTER.substring(0, 66), MASTER.substring(0, 66) + "ａ", MASTER + "0", VECTORS[0][0]}) {
            assertThrows(IllegalArgumentException.class, () -> TonPublicAddress.normalizeRaw(bad));
            assertThrows(IllegalArgumentException.class, () -> TonPublicAddress.encodeFriendly(bad, true, false, true));
        }
    }

    @Test public void rejectsMalformedFriendlyTextAndChecksum() {
        String valid = VECTORS[0][0];
        String mixed = valid.replaceFirst("-", "+");
        for (String bad : new String[]{null, "", valid.substring(1), valid + "=", mixed,
                valid.substring(0, 47) + "A", valid.substring(0, 47) + " ", MASTER}) {
            assertThrows(IllegalArgumentException.class, () -> TonPublicAddress.decodeFriendly(bad));
        }
    }

    @Test public void rejectsUnsupportedTagAndWorkchainEvenWithValidChecksum() {
        assertThrows(IllegalArgumentException.class, () -> TonPublicAddress.decodeFriendly(
                "E_9Tj6fMJP-OqhAdhKXxq36DL-HYSzCc3-9O6UNzqsgPfak8"));
        assertThrows(IllegalArgumentException.class, () -> TonPublicAddress.decodeFriendly(
                "EQFTj6fMJP-OqhAdhKXxq36DL-HYSzCc3-9O6UNzqsgPffPD"));
    }
}
