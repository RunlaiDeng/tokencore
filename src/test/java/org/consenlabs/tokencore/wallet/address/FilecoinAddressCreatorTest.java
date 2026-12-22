package org.consenlabs.tokencore.wallet.address;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class FilecoinAddressCreatorTest {
    @Test
    void derivesDeterministicSecpAddressWithLocalAdapterOnly() {
        // Public scalar-2 fixture; no network, user wallets or real funds.
        String testKey = "0000000000000000000000000000000000000000000000000000000000000002";
        byte[] keyBytes = new byte[32];
        keyBytes[31] = 2;
        FilecoinAddressCreator creator = new FilecoinAddressCreator();
        String first = creator.fromPrivateKey(testKey);
        // Independent secp256k1 public key + BLAKE2b + RFC4648 base32 reference.
        String canonical = "f1zq74sjmud64dhfowxkybc3sbw3abpcxbckglw6i";
        assertEquals(canonical + "=", first);
        assertEquals(canonical, creator.canonicalFromPrivateKey(keyBytes, true));
        assertEquals("t" + canonical.substring(1), creator.canonicalFromPrivateKey(keyBytes, false));
        assertEquals(first, creator.fromPrivateKey(keyBytes));
    }
}
