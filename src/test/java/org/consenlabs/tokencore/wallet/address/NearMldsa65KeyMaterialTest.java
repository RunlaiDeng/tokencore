package org.consenlabs.tokencore.wallet.address;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.bitcoinj.core.Base58;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.transaction.NearTransfer;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class NearMldsa65KeyMaterialTest {
    // The two official public NEP-649 mnemonic vectors, never fund test addresses.
    @Test
    void matchesBothPublishedNep649DefaultPathVectors() throws IOException {
        for (JsonNode vector : vectors()) {
            String mnemonic = vector.get("mnemonic").asText();
            String path = vector.get("path").asText();
            byte[] seed = NearMldsa65KeyMaterial.deriveSeed(mnemonic, path);
            assertEquals(vector.get("seed").asText(), NumericUtil.bytesToHex(seed));
            String key = NearTransfer.mldsa65AccessKey(seed);
            assertTrue(key.startsWith("ml-dsa-65:"));
            byte[] publicKey = Base58.decode(key.substring("ml-dsa-65:".length()));
            assertEquals(1952, publicKey.length);
            assertEquals(vector.get("publicKeySha256").asText(), NumericUtil.bytesToHex(Hash.sha256(publicKey)));
        }
        assertEquals("m/44'/397'/0'", NearMldsa65KeyMaterial.accountPath(0));
        assertEquals("m/44'/397'/0'/0'/1'", NearMldsa65KeyMaterial.accountPath(0, 0, 1));
    }

    @Test
    void differentDefaultPathsAndChainDomainsRemainDistinct() throws IOException {
        String mnemonic = vectors().get(0).get("mnemonic").asText();
        byte[] shortPath = NearMldsa65KeyMaterial.deriveSeed(mnemonic, NearMldsa65KeyMaterial.accountPath(0));
        byte[] fullPath = NearMldsa65KeyMaterial.deriveSeed(mnemonic, NearMldsa65KeyMaterial.accountPath(0, 0, 1));
        assertFalse(Arrays.equals(shortPath, fullPath));
        assertFalse(Arrays.equals(shortPath,
                SuiMldsa65KeyMaterial.deriveSeed(mnemonic, SuiMldsa65KeyMaterial.accountPath(0, 0, 0))));
        assertFalse(Arrays.equals(shortPath,
                SolanaKeyMaterial.deriveSeed(mnemonic, SolanaKeyMaterial.accountPath(0))));
        String path = NearMldsa65KeyMaterial.accountPath(0);
        char[] decomposed = "  cafe\u0301 ".toCharArray();
        assertArrayEquals(NearMldsa65KeyMaterial.deriveSeed(mnemonic, "  caf\u00e9 ".toCharArray(), path),
                NearMldsa65KeyMaterial.deriveSeed(mnemonic, decomposed, path));
        assertArrayEquals("  cafe\u0301 ".toCharArray(), decomposed);
        assertFalse(Arrays.equals(shortPath, NearMldsa65KeyMaterial.deriveSeed(mnemonic, decomposed, path)));
    }

    @Test
    void rejectsForeignIncompleteUnhardenedAndOverflowingPaths() throws IOException {
        String mnemonic = vectors().get(0).get("mnemonic").asText();
        for (String path : new String[]{null, "", "m/94'/784'/0'/0'/0'", "m/44'/397'", "m/44'/397'/0",
                "m/44'/397'/0'/0'", "m/44'/397'/00'", "m/44'/397'/2147483648'",
                "m/44'/397'/0'/2147483648'/1'", "m/44'/397'/0'/0'/2147483648'", "m/44'/397'/0'/0'/1'/2'"}) {
            assertThrows(IllegalArgumentException.class, () -> NearMldsa65KeyMaterial.deriveSeed(mnemonic, path));
        }
        assertThrows(IllegalArgumentException.class, () -> NearMldsa65KeyMaterial.accountPath(-1));
        assertThrows(IllegalArgumentException.class, () -> NearMldsa65KeyMaterial.accountPath(0, -1, 1));
        assertThrows(IllegalArgumentException.class, () -> NearMldsa65KeyMaterial.accountPath(0, 0, -1));
        assertEquals("m/44'/397'/2147483647'/0'/1'", NearMldsa65KeyMaterial.accountPath(Integer.MAX_VALUE, 0, 1));
    }

    @Test
    void derivedPublicKeyWorksWithExistingBoundedOfflineNamedAccountSigner() throws IOException {
        JsonNode vector = vectors().get(0);
        String mnemonic = vector.get("mnemonic").asText();
        byte[] seed = NearMldsa65KeyMaterial.deriveSeed(mnemonic, vector.get("path").asText());
        NearTransfer transfer = new NearTransfer("synthetic-recovery-fixture.testnet", "synthetic-destination-fixture.testnet",
                NearTransfer.mldsa65AccessKey(seed), BigInteger.valueOf(1), BigInteger.ONE,
                "4wBqpZM9xaSheZzJSMawUKKwhdpChKbZ5eu5ky4Vigw");
        NearTransfer.Signed signed = transfer.signMldsa65(seed);
        byte[] bytes = Base64.getDecoder().decode(signed.getTransactionBase64());
        int length = transfer.unsignedTransaction().length;
        assertEquals(2, bytes[length]);
        assertTrue(transfer.verifyMldsa65(Arrays.copyOfRange(bytes, length + 1, bytes.length)));
        assertThrows(IllegalArgumentException.class, () -> transfer.signMldsa65(
                NearMldsa65KeyMaterial.deriveSeed(mnemonic, NearMldsa65KeyMaterial.accountPath(0, 0, 1))));
        assertThrows(IllegalArgumentException.class, () -> transfer.signEd25519(seed));
    }

    private static JsonNode vectors() throws IOException {
        try (InputStream stream = NearMldsa65KeyMaterialTest.class.getResourceAsStream("/near-nep649-hd-reference.json")) {
            assertNotNull(stream, "public NEP-649 fixture missing");
            return new ObjectMapper().readTree(stream);
        }
    }
}
