package org.consenlabs.tokencore.wallet.chain;

import org.consenlabs.tokencore.wallet.model.ChainType;
import org.junit.jupiter.api.Test;

import static org.consenlabs.tokencore.wallet.chain.ChainCapabilities.Feature.ENCRYPTED_KEY_IMPORT;
import static org.consenlabs.tokencore.wallet.chain.ChainCapabilities.Feature.NATIVE_SEGWIT_TRANSFER;
import static org.consenlabs.tokencore.wallet.chain.ChainCapabilities.Level.LOCAL_TESTED;
import static org.consenlabs.tokencore.wallet.chain.ChainCapabilities.Level.NOT_IMPLEMENTED;
import static org.junit.jupiter.api.Assertions.assertEquals;

class ChainCapabilitiesNormalizationTest {
    @Test
    void ethereumPreservesKeyImportForAnEquivalentRegistryName() {
        assertEquals(LOCAL_TESTED, ChainCapabilities.describe("  eThErEuM\t").get(ENCRYPTED_KEY_IMPORT));
        assertEquals(ChainCapabilities.describe(ChainType.ETHEREUM),
                     ChainCapabilities.describe("  eThErEuM\t"));
    }

    @Test
    void bitcoinPreservesNativeSegwitWithoutAdvertisingItForOtherUtxoChains() {
        assertEquals(LOCAL_TESTED, ChainCapabilities.describe("  bItCoIn\t").get(NATIVE_SEGWIT_TRANSFER));
        assertEquals(ChainCapabilities.describe(ChainType.BITCOIN),
                     ChainCapabilities.describe("  bItCoIn\t"));
        assertEquals(NOT_IMPLEMENTED, ChainCapabilities.describe("  litecoin\t").get(NATIVE_SEGWIT_TRANSFER));
    }
}
