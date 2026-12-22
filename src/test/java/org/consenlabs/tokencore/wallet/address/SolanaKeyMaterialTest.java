package org.consenlabs.tokencore.wallet.address;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.chain.ChainCapabilities;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.TokenException;
import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class SolanaKeyMaterialTest {
    // Public Solana Cookbook phrase and cross-checked bip39 / Solana SDK fixture; never fund.
    private static final String PHRASE = "neither lonely flavor argue grass remind eye tag avocado spot unusual intact";
    private static final String ADDRESS = "5vftMkHL72JaJG6ExQfGAsT2uGVHpRR7oTNUPMs68Y2N";
    private static final String ACCOUNT_SEED = "95756468025e5f69cf191815b443d5aedf7f6d613ef729b3e2a3031fd7aa4f31";
    private static final String CLI_JSON = "[149,117,100,104,2,94,95,105,207,25,24,21,180,67,213,174,"
            + "223,127,109,97,62,247,41,179,226,163,3,31,215,170,79,49,73,46,127,160,13,48,34,32,197,"
            + "132,190,20,47,119,109,26,89,49,122,178,182,240,76,159,2,188,63,126,147,29,162,83]";

    @Test
    void matchesOfficialSlip10RootAndHardenedChildTestVector() {
        byte[] master = NumericUtil.hexToBytes("000102030405060708090a0b0c0d0e0f");
        assertEquals("2b4be7f19ee27bbf30c667b642d5f4aa69fd169872f8fc3059c08ebae2eb19e7",
                NumericUtil.bytesToHex(SolanaKeyMaterial.deriveSlip10Seed(master)));
        assertEquals("8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793",
                NumericUtil.bytesToHex(SolanaKeyMaterial.deriveSlip10Seed(master, 0, 1, 2, 2, 1_000_000_000)));
        assertThrows(IllegalArgumentException.class, () -> SolanaKeyMaterial.deriveSlip10Seed(master, -1));
    }

    @Test
    void matchesCookbookAddressesAndExplicitLegacyPathVariants() {
        String zero = SolanaKeyMaterial.accountPath(0);
        assertEquals("m/44'/501'/0'/0'", zero);
        byte[] seed = SolanaKeyMaterial.deriveSeed(" \n" + PHRASE.replace(" ", "\t") + " \n", zero);
        assertEquals(ACCOUNT_SEED, NumericUtil.bytesToHex(seed));
        assertEquals(ADDRESS, address(seed));
        assertEquals("GcXbfQ5yY3uxCyBNDPBbR5FjumHf89E7YHXuULfGDBBv",
                address(SolanaKeyMaterial.deriveSeed(PHRASE, SolanaKeyMaterial.accountPath(1))));
        assertEquals("ZtSqp8BQkKFvahawCS9Mf15gzFuedeWWDkYap3qQEe4",
                address(SolanaKeyMaterial.deriveSeed(PHRASE, "m/44'/501'/0'")));
        assertEquals("5LB1MxtN9CMreLYii2CfUsALG7CW9sRm39EyuR4XWswX",
                address(SolanaKeyMaterial.deriveSeed(PHRASE, "m/44'/501'")));
        assertEquals("7a42BJYVHuoppftkedxLEg8rYJuF4PQanAHnmsogpm9m",
                address(SolanaKeyMaterial.deriveSeed(PHRASE, SolanaKeyMaterial.accountPath(Integer.MAX_VALUE))));
    }

    @Test
    void preservesBip39PassphraseWhitespaceAndNormalizesUnicode() {
        String path = SolanaKeyMaterial.accountPath(0);
        char[] composed = "  caf\u00e9  ".toCharArray();
        char[] decomposed = "  cafe\u0301  ".toCharArray();
        byte[] seed = SolanaKeyMaterial.deriveSeed(PHRASE, composed, path);
        assertEquals("23oxx8CX4UKJHjPfnixThfdL6W6ExDAgx7MaTT7LnSrN", address(seed));
        assertArrayEquals(seed, SolanaKeyMaterial.deriveSeed(PHRASE, decomposed, path));
        assertFalse(Arrays.equals(seed, SolanaKeyMaterial.deriveSeed(PHRASE, "caf\u00e9".toCharArray(), path)));
        assertArrayEquals("  caf\u00e9  ".toCharArray(), composed);
    }

    @Test
    void rejectsAmbiguousPathsAndBadMnemonicWithoutEchoingInputs() {
        for (String path : new String[]{null, "", "m", "m/44'/60'/0'/0'", "m/44'/501'/0/0'",
                "m/44'/501'/00'/0'", "m/44'/501'/2147483648'/0'", "m/44'/501'/0'/0'/0'"}) {
            assertThrows(IllegalArgumentException.class, () -> SolanaKeyMaterial.deriveSeed(PHRASE, path));
        }
        assertThrows(IllegalArgumentException.class, () -> SolanaKeyMaterial.accountPath(-1));
        assertThrows(TokenException.class, () -> SolanaKeyMaterial.deriveSeed(
                PHRASE.replace("intact", "apple"), SolanaKeyMaterial.accountPath(0)));
        assertThrows(IllegalArgumentException.class, () -> SolanaKeyMaterial.deriveSeed(
                PHRASE, new char[4097], SolanaKeyMaterial.accountPath(0)));
    }

    @Test
    void restoresSdkCliKeypairAndRejectsMismatchedPublicKey() {
        assertEquals(ACCOUNT_SEED, NumericUtil.bytesToHex(SolanaKeyMaterial.decodeCliKeypairJson(CLI_JSON)));
        byte[] pair = NumericUtil.hexToBytes(ACCOUNT_SEED);
        pair = Arrays.copyOf(pair, 64);
        System.arraycopy(SolanaAddressCreator.decodeAddress(ADDRESS), 0, pair, 32, 32);
        assertArrayEquals(SolanaKeyMaterial.decodeCliKeypairJson(CLI_JSON), SolanaKeyMaterial.decodeCliKeypair(pair));
        assertEquals(149, pair[0] & 255);
        pair[63] ^= 1;
        final byte[] mismatched = pair;
        assertThrows(IllegalArgumentException.class, () -> SolanaKeyMaterial.decodeCliKeypair(mismatched));
        assertThrows(IllegalArgumentException.class, () -> SolanaKeyMaterial.decodeCliKeypair(new byte[32]));
    }

    @Test
    void rejectsMalformedUnsignedByteArraysAndTrailingInput() {
        for (String json : new String[]{null, "[]", "{}", CLI_JSON + " []",
                CLI_JSON.replace("[149,", "[256,"), CLI_JSON.replace("[149,", "[-1,"),
                CLI_JSON.replace("[149,", "[149.0,"), CLI_JSON.replace("[149,", "[\"149\","),
                CLI_JSON.replace("[149,", "[9999999999999,"), "[" + String.join("", java.util.Collections.nCopies(1025, "0")) + "]"}) {
            Exception error = assertThrows(IllegalArgumentException.class, () -> SolanaKeyMaterial.decodeCliKeypairJson(json));
            assertNull(error.getCause(), "Do not leak original parsing context");
            assertFalse(error.getMessage().contains("9999999999999"));
        }
    }

    @Test
    void advertisesOnlyLocalDerivationNotRpc() {
        assertEquals(ChainCapabilities.Level.LOCAL_TESTED, ChainCapabilities.describe(ChainType.SOLANA)
                .get(ChainCapabilities.Feature.MNEMONIC_DERIVATION));
        assertEquals(ChainCapabilities.Level.NOT_IMPLEMENTED, ChainCapabilities.describe(ChainType.SOLANA)
                .get(ChainCapabilities.Feature.RPC_BROADCAST));
    }

    private static String address(byte[] seed) {
        return new SolanaAddressCreator().fromPrivateKey(seed);
    }
}
