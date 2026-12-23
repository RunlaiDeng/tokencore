package org.consenlabs.tokencore.wallet.address;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.TokenException;
import org.consenlabs.tokencore.wallet.transaction.SuiTransfer;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.*;

class SuiMldsa65KeyMaterialTest {
    // Public fixtures; never fund these addresses.
    private static final String PHRASE12 = "neither lonely flavor argue grass remind eye tag avocado spot unusual intact";
    private static final String PHRASE24 = String.join(" ", Collections.nCopies(23, "abandon")) + " art";

    @Test
    void matchesOfficialSdkSeedAndAddressForEachExactHardenedPath() throws IOException {
        for (JsonNode vector : vectors()) {
            String label = vector.get("label").asText();
            String path = vector.get("path").asText();
            String phrase = label.equals("256-bit-example") || label.equals("nfkd-passphrase") ? PHRASE24 : PHRASE12;
            char[] passphrase = label.equals("nfkd-passphrase") ? "  caf\u00e9  ".toCharArray() : new char[0];
            byte[] seed = SuiMldsa65KeyMaterial.deriveSeed(phrase, passphrase, path);
            assertEquals("MLDSA65", vector.get("scheme").asText());
            assertEquals(vector.get("seed").asText(), NumericUtil.bytesToHex(seed), label);
            assertEquals(vector.get("address").asText(), new SuiAddressCreator().fromMldsa65Seed(seed), label);
        }
        assertEquals("m/94'/784'/0'/0'/0'", SuiMldsa65KeyMaterial.accountPath(0, 0, 0));
        assertEquals("m/94'/784'/2147483647'/0'/0'", SuiMldsa65KeyMaterial.accountPath(Integer.MAX_VALUE, 0, 0));
    }

    @Test
    void normalizesPassphraseUnicodeButPreservesWhitespaceAndInputBuffers() {
        String path = SuiMldsa65KeyMaterial.accountPath(1, 1, 1);
        char[] original = "  cafe\u0301  ".toCharArray();
        byte[] seed = SuiMldsa65KeyMaterial.deriveSeed(PHRASE24, original, path);
        assertArrayEquals(seed, SuiMldsa65KeyMaterial.deriveSeed(PHRASE24, "  caf\u00e9  ".toCharArray(), path));
        assertFalse(Arrays.equals(seed, SuiMldsa65KeyMaterial.deriveSeed(PHRASE24, "caf\u00e9".toCharArray(), path)));
        assertArrayEquals("  cafe\u0301  ".toCharArray(), original);
        assertArrayEquals(SuiMldsa65KeyMaterial.deriveSeed(PHRASE12, path),
                SuiMldsa65KeyMaterial.deriveSeed(" \n" + PHRASE12.replace(" ", "\t") + " \n", path));
    }

    @Test
    void rejectsNoncanonicalForeignOrOverflowingPathsAndMalformedInput() {
        for (String path : new String[]{null, "", "m/44'/784'/0'/0'/0'", "m/94'/397'/0'/0'/0'",
                "m/94'/784'/0'/0'/0", "m/94'/784'/0'/0'", "m/94'/784'/00'/0'/0'",
                "m/94'/784'/2147483648'/0'/0'", "m/94'/784'/-1'/0'/0'", "m/94'/784'/0'/0'/0'/1'"}) {
            assertThrows(IllegalArgumentException.class, () -> SuiMldsa65KeyMaterial.deriveSeed(PHRASE12, path));
        }
        assertThrows(IllegalArgumentException.class, () -> SuiMldsa65KeyMaterial.accountPath(-1, 0, 0));
        assertThrows(IllegalArgumentException.class, () -> SuiMldsa65KeyMaterial.accountPath(0, -1, 0));
        assertThrows(IllegalArgumentException.class, () -> SuiMldsa65KeyMaterial.accountPath(0, 0, -1));
        String path = SuiMldsa65KeyMaterial.accountPath(0, 0, 0);
        assertThrows(TokenException.class, () -> SuiMldsa65KeyMaterial.deriveSeed(PHRASE24.replace("art", "abandon"), path));
        assertThrows(IllegalArgumentException.class, () -> SuiMldsa65KeyMaterial.deriveSeed("abandon", path));
        assertThrows(IllegalArgumentException.class, () -> SuiMldsa65KeyMaterial.deriveSeed(PHRASE12, null, path));
        assertThrows(IllegalArgumentException.class, () -> SuiMldsa65KeyMaterial.deriveSeed(PHRASE12, new char[4097], path));
        assertThrows(IllegalArgumentException.class, () -> SuiMldsa65KeyMaterial.deriveSeed(PHRASE12, new char[]{'\ud800'}, path));
        assertThrows(IllegalArgumentException.class, () -> SuiMldsa65KeyMaterial.deriveSeed(PHRASE12, new char[]{'\udc00'}, path));
    }

    @Test
    void recoveredKeyWorksWithBoundedOfflineSuiPaymentAndSdkPublicKey() throws IOException {
        JsonNode vector = vectors().get(3);
        String path = vector.get("path").asText();
        byte[] seed = SuiMldsa65KeyMaterial.deriveSeed(PHRASE24, path);
        String sender = vector.get("address").asText();
        SuiTransfer transfer = new SuiTransfer(sender,
                "0x7799ea80594c35644321148485238c7a7a1c6549809e1795e6747c6d4da2504c",
                BigInteger.valueOf(1), "0x9876", BigInteger.valueOf(7),
                "US517G5965aydkZ46HS38QLi7UQiSojurfbQfKCELFx", BigInteger.valueOf(1000),
                BigInteger.valueOf(50_000_000), BigInteger.valueOf(77));
        SuiTransfer.Signed signed = transfer.signMldsa65(seed);
        assertTrue(transfer.verifyMldsa65(signed.getSignatureBase64()));
        byte[] serialized = Base64.getDecoder().decode(signed.getSignatureBase64());
        assertEquals(7, serialized[0]);
        assertEquals(vector.get("publicKeySha256").asText(),
                NumericUtil.bytesToHex(Hash.sha256(Arrays.copyOfRange(serialized, 3310, serialized.length))));
        assertThrows(IllegalArgumentException.class, () -> transfer.signEd25519(seed));
        byte[] different = SuiMldsa65KeyMaterial.deriveSeed(PHRASE12, path);
        assertThrows(IllegalArgumentException.class, () -> transfer.signMldsa65(different));
    }

    @Test
    void advertisesPqRecoveryNotGeneralMnemonicOrNetworkOperations() {
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED, ChainCapabilities.describe(ChainType.SUI)
                .get(ChainCapabilities.Feature.POST_QUANTUM_MNEMONIC_DERIVATION));
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED, ChainCapabilities.describe(ChainType.NEAR)
                .get(ChainCapabilities.Feature.POST_QUANTUM_MNEMONIC_DERIVATION));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.SUI)
                .get(ChainCapabilities.Feature.MNEMONIC_DERIVATION));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.NEAR)
                .get(ChainCapabilities.Feature.MNEMONIC_DERIVATION));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.ETHEREUM)
                .get(ChainCapabilities.Feature.POST_QUANTUM_MNEMONIC_DERIVATION));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.SUI)
                .get(ChainCapabilities.Feature.RPC_BROADCAST));
    }

    private static JsonNode vectors() throws IOException {
        try (InputStream stream = SuiMldsa65KeyMaterialTest.class.getResourceAsStream("/sui-mldsa65-hd-reference.json")) {
            assertNotNull(stream, "public SDK fixture missing");
            return new ObjectMapper().readTree(stream);
        }
    }
}
