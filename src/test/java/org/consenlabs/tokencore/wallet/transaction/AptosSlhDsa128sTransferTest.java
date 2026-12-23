package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.AptosAddressCreator;
import org.consenlabs.tokencore.wallet.address.AptosSlhDsa128sKeyMaterial;
import org.consenlabs.tokencore.wallet.address.NearMldsa65KeyMaterial;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.TokenException;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Base64;

import static org.junit.jupiter.api.Assertions.*;

class AptosSlhDsa128sTransferTest {
    // Public synthetic fixtures. Never fund or reuse any of these keys.
    private static final String MNEMONIC12 = "neither lonely flavor argue grass remind eye tag avocado spot unusual intact";
    private static final String MNEMONIC24 = String.join(" ", java.util.Collections.nCopies(23, "abandon")) + " art";

    @Test
    void matchesOfficialSdkThreeSeedAndMnemonicAccountsAndTransactionBytes() throws IOException {
        for (JsonNode fixture : vectors()) {
            byte[] expectedSeed = key(fixture, "seed");
            byte[] seed = fixture.get("path").isNull() ? expectedSeed.clone() :
                    AptosSlhDsa128sKeyMaterial.deriveSeed(
                            fixture.get("label").asText().equals("mnemonic-12") ? MNEMONIC12 : MNEMONIC24,
                            fixture.get("path").asText());
            byte[] publicKey = AptosSlhDsa128sTransfer.publicKeyFromSeed(seed);
            assertArrayEquals(expectedSeed, seed);
            assertArrayEquals(key(fixture, "publicKey"), publicKey);
            assertEquals(fixture.get("address").asText(), AptosSlhDsa128sTransfer.addressFromPublicKey(publicKey));
            assertEquals(fixture.get("address").asText(), AptosSlhDsa128sTransfer.addressFromSeed(seed));
            if (!fixture.has("raw")) {
                continue;
            }
            AptosSlhDsa128sTransfer transfer = transfer(fixture, number(fixture, "amount"));
            byte[] raw = transfer.encodeUnsigned();
            assertEquals(fixture.get("raw").asText(), Base64.getEncoder().encodeToString(raw));
            TxSignResult result = transfer.sign(42, seed);
            assertArrayEquals(expectedSeed, seed);
            assertEquals(fixture.get("txHash").asText(), result.getTxHash());
            byte[] signed = Base64.getDecoder().decode(result.getSignedTx());
            assertEquals(fixture.get("signedSha256").asText(), NumericUtil.bytesToHex(Hash.sha256(signed)));
            assertArrayEquals(raw, Arrays.copyOf(signed, raw.length));
            int offset = raw.length;
            assertArrayEquals(new byte[]{4,2,5,32}, Arrays.copyOfRange(signed, offset, offset+4));
            assertArrayEquals(publicKey, Arrays.copyOfRange(signed, offset+4, offset+36));
            assertArrayEquals(new byte[]{4,(byte)0xb0,0x3d}, Arrays.copyOfRange(signed, offset+36, offset+39));
            byte[] signature = Arrays.copyOfRange(signed, offset+39, signed.length);
            assertEquals(AptosSlhDsa128sTransfer.SIGNATURE_BYTES, signature.length);
            assertEquals(fixture.get("signatureSha256").asText(),
                    NumericUtil.bytesToHex(Hash.sha256(signature)));
            assertTrue(transfer.verifySignature(42, publicKey, signature));
            assertFalse(transfer.verifySignature(41, publicKey, signature));
            assertFalse(transfer.verifySignature(42, new byte[32], signature));
            assertFalse(transfer.verifySignature(42, publicKey, new byte[32]));
            if (fixture.get("label").asText().equals("three-seed")) {
                assertFalse(transfer(fixture, BigInteger.ONE).verifySignature(42, publicKey, signature));
                signature[signature.length-1] ^= 1;
                assertFalse(transfer.verifySignature(42, publicKey, signature));
            }
        }
    }

    @Test
    void rejectsUnexpectedChainSignerAndAlgorithmBeforeReturningSignedBytes() throws IOException {
        JsonNode fixture = vectors().get(0);
        byte[] seed = key(fixture, "seed");
        AptosSlhDsa128sTransfer tx = transfer(fixture, BigInteger.ONE);
        assertThrows(IllegalArgumentException.class, () -> tx.sign(41, seed));
        assertThrows(IllegalArgumentException.class, () -> tx.sign(42, new byte[32]));
        assertThrows(IllegalArgumentException.class, () -> tx.sign(42, new byte[48]));
        assertThrows(IllegalArgumentException.class, () -> tx.sign(42, null));
        assertThrows(IllegalArgumentException.class, () -> transfer(fixture, BigInteger.ONE.shiftLeft(64)));
        assertThrows(IllegalArgumentException.class, () -> AptosSlhDsa128sTransfer.addressFromPublicKey(new byte[31]));
        assertThrows(IllegalArgumentException.class, () -> new AptosAddressCreator().fromPrivateKey(seed));
        assertNotEquals(AptosSlhDsa128sTransfer.addressFromPublicKey(key(fixture, "publicKey")),
                AptosAddressCreator.fromPublicKey(key(fixture, "publicKey")));
    }

    @Test
    void rejectsForeignNoncanonicalAndOutOfRangeDerivationPathsAndInvalidPhrases() {
        String path = AptosSlhDsa128sKeyMaterial.accountPath(0,0,0);
        assertEquals("m/44'/637'/0'/0'/0'", path);
        assertEquals("m/44'/637'/2147483647'/1'/2'",
                AptosSlhDsa128sKeyMaterial.accountPath(Integer.MAX_VALUE,1,2));
        for (String invalid : new String[]{null, "", "m/44'/397'/0'/0'/0'", "m/44'/637'/0'/0'/0",
                "m/44'/637'/00'/0'/0'", "m/44'/637'/2147483648'/0'/0'",
                "m/44'/637'/0'/2147483648'/0'", "m/44'/637'/0'/0'/2147483648'",
                "m/44'/637'/0'/0'/0'/0'"}) {
            assertThrows(IllegalArgumentException.class, () -> AptosSlhDsa128sKeyMaterial.deriveSeed(MNEMONIC12, invalid));
        }
        assertThrows(IllegalArgumentException.class, () -> AptosSlhDsa128sKeyMaterial.accountPath(0,-1,0));
        assertThrows(IllegalArgumentException.class, () -> AptosSlhDsa128sKeyMaterial.deriveSeed(null, path));
        assertThrows(IllegalArgumentException.class, () -> AptosSlhDsa128sKeyMaterial.deriveSeed("abandon", path));
        assertThrows(TokenException.class, () -> AptosSlhDsa128sKeyMaterial.deriveSeed(
                String.join(" ", java.util.Collections.nCopies(12, "abandon")), path));
        assertFalse(Arrays.equals(Arrays.copyOf(AptosSlhDsa128sKeyMaterial.deriveSeed(MNEMONIC12, path), 32),
                NearMldsa65KeyMaterial.deriveSeed(MNEMONIC12, NearMldsa65KeyMaterial.accountPath(0,0,0))));
    }

    @Test
    void capabilityIsLocalAndSpecificNotBroadcastOrGenericAddressRecovery() {
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED,
                ChainCapabilities.describe("aptos").get(ChainCapabilities.Feature.POST_QUANTUM_SIGNATURE));
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED,
                ChainCapabilities.describe("aptos").get(ChainCapabilities.Feature.POST_QUANTUM_MNEMONIC_DERIVATION));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED,
                ChainCapabilities.describe("aptos").get(ChainCapabilities.Feature.RPC_BROADCAST));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED,
                ChainCapabilities.describe("aptos").get(ChainCapabilities.Feature.MNEMONIC_DERIVATION));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED,
                ChainCapabilities.describe("xrp").get(ChainCapabilities.Feature.POST_QUANTUM_SIGNATURE));
    }

    private static BigInteger number(JsonNode fixture, String key) {
        return new BigInteger(fixture.get(key).asText());
    }

    private static byte[] key(JsonNode fixture, String key) {
        return NumericUtil.hexToBytes(fixture.get(key).asText());
    }

    private static AptosSlhDsa128sTransfer transfer(JsonNode fixture, BigInteger amount) {
        return new AptosSlhDsa128sTransfer(fixture.get("address").asText(), fixture.get("recipient").asText(),
                amount, number(fixture,"sequence"), number(fixture,"maxGas"),
                number(fixture,"gasPrice"), number(fixture,"expiry"), fixture.get("chainId").asInt());
    }

    private static JsonNode vectors() throws IOException {
        try (InputStream stream = AptosSlhDsa128sTransferTest.class.getResourceAsStream("/aptos-slh-dsa-reference.json")) {
            assertNotNull(stream, "official SDK fixture missing");
            return new ObjectMapper().readTree(stream);
        }
    }
}
