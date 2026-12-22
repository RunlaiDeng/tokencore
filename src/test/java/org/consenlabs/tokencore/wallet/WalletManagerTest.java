package org.consenlabs.tokencore.wallet;

import org.consenlabs.tokencore.foundation.utils.MnemonicUtil;
import org.consenlabs.tokencore.wallet.address.SolanaKeyMaterial;
import org.consenlabs.tokencore.wallet.model.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class WalletManagerTest {

    @TempDir
    Path tempDir;

    @BeforeEach
    void setUp() {
        WalletManager.storage = () -> tempDir.toFile();
        WalletManager.clearKeystoreMap();
        Identity.currentIdentity = null;
    }

    @Test
    void scanWallets_emptyDirectory_shouldNotThrow() {
        assertDoesNotThrow(() -> WalletManager.scanWallets());
        assertTrue(WalletManager.getKeyMap().isEmpty());
    }

    @Test
    void createIdentity_shouldCreateWallets() {
        Identity identity = Identity.createIdentity(
                "test", "password123", "", Network.MAINNET, Metadata.P2WPKH);

        assertNotNull(identity);
        assertNotNull(identity.getIdentifier());
        assertFalse(identity.getWallets().isEmpty());
    }

    @Test
    void deriveEthereumWallet_shouldReturnValidAddress() {
        Identity identity = Identity.createIdentity(
                "test", "password123", "", Network.MAINNET, Metadata.P2WPKH);

        Wallet wallet = identity.deriveWalletByMnemonics(
                ChainType.ETHEREUM, "password123", MnemonicUtil.randomMnemonicCodes());

        assertNotNull(wallet);
        assertNotNull(wallet.getAddress());
        assertEquals(40, wallet.getAddress().length());
    }

    @Test
    void deriveBitcoinWallet_shouldReturnValidAddress() {
        Identity identity = Identity.createIdentity(
                "test", "password123", "", Network.MAINNET, Metadata.P2WPKH);

        Wallet wallet = identity.deriveWalletByMnemonics(
                ChainType.BITCOIN, "password123", MnemonicUtil.randomMnemonicCodes());

        assertNotNull(wallet);
        assertNotNull(wallet.getAddress());
    }

    @Test
    void findWalletByAddress_shouldReturnWallet() {
        Identity identity = Identity.createIdentity(
                "test", "password123", "", Network.MAINNET, Metadata.P2WPKH);

        Wallet ethWallet = identity.deriveWalletByMnemonics(
                ChainType.ETHEREUM, "password123", MnemonicUtil.randomMnemonicCodes());

        Wallet found = WalletManager.findWalletByAddress(
                ChainType.ETHEREUM, ethWallet.getAddress());
        assertNotNull(found);
        assertEquals(ethWallet.getAddress(), found.getAddress());
    }


    @Test
    void findWalletByKeystore_ethereum_shouldReturnWallet() {
        Identity identity = Identity.createIdentity(
                "test", "password123", "", Network.MAINNET, Metadata.P2WPKH);

        Wallet ethWallet = identity.deriveWalletByMnemonics(
                ChainType.ETHEREUM, "password123", MnemonicUtil.randomMnemonicCodes());

        String keystore = WalletManager.exportKeystore(ethWallet.getId(), "password123");
        Wallet found = WalletManager.findWalletByKeystore(ChainType.ETHEREUM, keystore, "password123");

        assertNotNull(found);
        assertEquals(ethWallet.getAddress(), found.getAddress());
    }



    @Test
    void findWalletByMnemonic_dogecoin_shouldReturnWallet() {
        Identity identity = Identity.createIdentity(
                "test", "password123", "", Network.MAINNET, Metadata.NONE);

        List<String> mnemonics = MnemonicUtil.randomMnemonicCodes();
        Wallet dogeWallet = identity.deriveWalletByMnemonics(
                ChainType.DOGECOIN, "password123", mnemonics);

        String mnemonic = String.join(" ", mnemonics);
        Wallet found = WalletManager.findWalletByMnemonic(
                ChainType.DOGECOIN,
                Network.MAINNET,
                mnemonic,
                BIP44Util.DOGECOIN_MAINNET_PATH,
                Metadata.NONE);

        assertNotNull(found);
        assertEquals(dogeWallet.getAddress(), found.getAddress());
    }

    @Test
    void findWalletByAddress_notFound_shouldReturnNull() {
        Identity.createIdentity(
                "test", "password123", "", Network.MAINNET, Metadata.P2WPKH);

        Wallet found = WalletManager.findWalletByAddress(
                ChainType.ETHEREUM, "nonexistentaddress");
        assertNull(found);
    }

    @Test
    void exportPrivateKey_shouldReturnHexKey() {
        Identity identity = Identity.createIdentity(
                "test", "password123", "", Network.MAINNET, Metadata.P2WPKH);

        Wallet ethWallet = identity.deriveWalletByMnemonics(
                ChainType.ETHEREUM, "password123", MnemonicUtil.randomMnemonicCodes());

        String privateKey = WalletManager.exportPrivateKey(ethWallet.getId(), "password123");
        assertNotNull(privateKey);
        assertTrue(privateKey.length() > 0);
    }

    @Test
    void exportMnemonic_shouldReturnMnemonicAndPath() {
        Identity identity = Identity.createIdentity(
                "test", "password123", "", Network.MAINNET, Metadata.P2WPKH);

        Wallet ethWallet = identity.deriveWalletByMnemonics(
                ChainType.ETHEREUM, "password123", MnemonicUtil.randomMnemonicCodes());

        MnemonicAndPath result = WalletManager.exportMnemonic(ethWallet.getId(), "password123");
        assertNotNull(result);
        assertNotNull(result.getMnemonic());
        String[] words = result.getMnemonic().split(" ");
        assertEquals(12, words.length);
    }

    @Test
    void changePassword_shouldWork() {
        Identity identity = Identity.createIdentity(
                "test", "password123", "", Network.MAINNET, Metadata.P2WPKH);

        Wallet ethWallet = identity.deriveWalletByMnemonics(
                ChainType.ETHEREUM, "password123", MnemonicUtil.randomMnemonicCodes());

        assertDoesNotThrow(() ->
                WalletManager.changePassword(ethWallet.getId(), "password123", "newpass456"));
    }

    @Test
    void removeWallet_shouldRemoveFromMap() {
        Identity identity = Identity.createIdentity(
                "test", "password123", "", Network.MAINNET, Metadata.P2WPKH);

        Wallet ethWallet = identity.deriveWalletByMnemonics(
                ChainType.ETHEREUM, "password123", MnemonicUtil.randomMnemonicCodes());

        String walletId = ethWallet.getId();
        assertNotNull(WalletManager.findWalletById(walletId));

        WalletManager.removeWallet(walletId, "password123");
        assertNull(WalletManager.findWalletById(walletId));
    }

    @Test
    void removeWallet_wrongPassword_shouldThrow() {
        Identity identity = Identity.createIdentity(
                "test", "password123", "", Network.MAINNET, Metadata.P2WPKH);

        Wallet ethWallet = identity.deriveWalletByMnemonics(
                ChainType.ETHEREUM, "password123", MnemonicUtil.randomMnemonicCodes());

        assertThrows(TokenException.class, () ->
                WalletManager.removeWallet(ethWallet.getId(), "wrongpassword"));
    }

    @Test
    void mustFindWalletById_nonExistent_shouldThrow() {
        assertThrows(TokenException.class, () ->
                WalletManager.mustFindWalletById("nonexistent-id"));
    }

    @Test
    void restoresSolanaDerivationIntoAnEncryptedWalletAndReloadsIt() throws Exception {
        Identity.createIdentity("test", "password123", "", Network.TESTNET, Metadata.NONE);
        // Public Solana Cookbook recovery phrase, not a customer secret.
        String words = "neither lonely flavor argue grass remind eye tag avocado spot unusual intact";
        byte[] seed = SolanaKeyMaterial.deriveSeed(words, SolanaKeyMaterial.accountPath(0));
        byte[] expected = seed.clone();
        Metadata metadata = new Metadata(ChainType.SOLANA, Network.TESTNET, "Solana test", "");
        metadata.setSource(Metadata.FROM_MNEMONIC);
        try {
            Wallet wallet = WalletManager.importSolanaSeed(metadata, seed, "test-only-password");
            assertArrayEquals(expected, seed);
            assertEquals("5vftMkHL72JaJG6ExQfGAsT2uGVHpRR7oTNUPMs68Y2N", wallet.getAddress());
            assertFalse(wallet.hasMnemonic());
            String keystore = WalletManager.exportKeystore(wallet.getId(), "test-only-password");
            assertFalse(keystore.contains(words));
            assertFalse(keystore.contains("95756468025e5f69cf191815b443d5aedf7f6d613ef729b3e2a3031fd7aa4f31"));
            assertEquals(wallet.getId(),
                    WalletManager.findWalletByKeystore(ChainType.SOLANA, keystore, "test-only-password").getId());
            com.fasterxml.jackson.databind.node.ObjectNode v3 =
                    (com.fasterxml.jackson.databind.node.ObjectNode) new com.fasterxml.jackson.databind.ObjectMapper()
                            .readTree(keystore);
            v3.remove("address");
            assertEquals(Messages.WALLET_INVALID_KEYSTORE, assertThrows(TokenException.class,
                    () -> WalletManager.findWalletByKeystore(ChainType.SOLANA, v3.toString(), "test-only-password")).getMessage());
            assertThrows(TokenException.class,
                    () -> WalletManager.importSolanaSeed(metadata, seed, "test-only-password"));
            WalletManager.scanWallets();
            Wallet loaded = WalletManager.findWalletByAddress(ChainType.SOLANA, wallet.getAddress());
            assertNotNull(loaded);
            assertEquals(wallet.getId(), loaded.getId());
            assertArrayEquals(seed, loaded.getKeystore().decryptCiphertext("test-only-password"));
        } finally {
            Arrays.fill(seed, (byte) 0);
            Arrays.fill(expected, (byte) 0);
        }
    }

    @Test
    void rejectsSolanaSeedImportWithoutAnIdentityBeforeWritingTheWallet() {
        Metadata metadata = new Metadata(ChainType.SOLANA, Network.TESTNET, "unconfigured", "");
        assertThrows(TokenException.class,
                () -> WalletManager.importSolanaSeed(metadata, new byte[32], "test-only-password"));
        assertTrue(WalletManager.getKeyMap().isEmpty());
    }

    @Test
    void importWalletFromPrivateKey_ethereum() {
        Identity.createIdentity(
                "test", "password123", "", Network.MAINNET, Metadata.P2WPKH);

        Metadata metadata = new Metadata();
        metadata.setChainType(ChainType.ETHEREUM);
        metadata.setSource(Metadata.FROM_PRIVATE);

        String privKey = "4c0883a69102937d6231471b5dbb6204fe512961708279f14a15c89a7e5a5c3c";
        Wallet wallet = WalletManager.importWalletFromPrivateKey(
                metadata, privKey, "password123", true);

        assertNotNull(wallet);
        assertNotNull(wallet.getAddress());
        assertEquals(40, wallet.getAddress().length());
    }
}
