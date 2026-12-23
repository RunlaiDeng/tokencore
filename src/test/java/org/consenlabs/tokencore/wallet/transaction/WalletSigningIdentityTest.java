package org.consenlabs.tokencore.wallet.transaction;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;
import org.consenlabs.tokencore.wallet.chain.ChainRegistry;
import org.consenlabs.tokencore.wallet.chain.EvmChainRegistration;
import org.consenlabs.tokencore.wallet.keystore.V3Keystore;
import org.consenlabs.tokencore.wallet.keystore.V3MnemonicKeystore;
import org.consenlabs.tokencore.wallet.model.BIP44Util;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.model.Network;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.Locale;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.*;

class WalletSigningIdentityTest {
    // Public scalar-1/scalar-2 test fixtures. Every call is offline and no raw transaction is sent.
    private static final String KEY = "0000000000000000000000000000000000000000000000000000000000000001";
    private static final String EVM = "7e5f4552091a69125d5dfcb7b8c2659029395bdf";
    private static final String OTHER_EVM = "2b5ad5c4795c026514f8317c7a215e218dccd6cf";
    private static final String TRON_HEX = "41" + EVM;
    private static final String TRON_BASE58 = "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC";
    private static final String PASSWORD = "public-offline-wallet-fixture";
    private static final String NAMED_EVM = "WALLET_SIGNING_FIXTURE_EVM";
    private static final BigInteger NAMED_ID = BigInteger.valueOf(2147483648L);

    @Test
    void evmPathsRejectWrongFamilyAndInvalidAddressBeforeUnlock() {
        for (String type : Arrays.asList(ChainType.TRON, ChainType.SOLANA, ChainType.FILECOIN,
                ChainType.BITCOIN, ChainType.EOS, "UNREGISTERED_SIGNING_FIXTURE", null)) {
            Wallet otherFamily = neverUnlock(type, EVM);
            assertThrows(IllegalArgumentException.class, () -> legacy().signTransaction("50", PASSWORD, otherFamily));
            assertThrows(IllegalArgumentException.class, () -> type2(BigInteger.valueOf(50))
                    .signTransaction("50", PASSWORD, otherFamily));
        }
        for (String address : Arrays.asList(null, "", "0x00", " " + EVM, TRON_HEX, "z" + EVM.substring(1))) {
            Wallet malformed = neverUnlock(ChainType.ETHEREUM, address);
            assertThrows(IllegalArgumentException.class, () -> legacy().signTransaction("50", PASSWORD, malformed));
            assertThrows(IllegalArgumentException.class, () -> type2(BigInteger.valueOf(50))
                    .signTransaction("50", PASSWORD, malformed));
        }
    }

    @Test
    void evmNamedWalletMustMatchExplicitChainAndKeepExactSignedEncoding() {
        ChainRegistry.getInstance().registerEvm(
                new EvmChainRegistration(NAMED_EVM, NAMED_ID.longValueExact(), BIP44Util.ETHEREUM_PATH));
        String wrongId = "2147483649";
        Wallet namedNoUnlock = neverUnlock(NAMED_EVM, EVM);
        assertThrows(IllegalArgumentException.class, () -> legacy().signTransaction(wrongId, PASSWORD, namedNoUnlock));
        assertThrows(IllegalArgumentException.class, () -> type2(new BigInteger(wrongId))
                .signTransaction(wrongId, PASSWORD, namedNoUnlock));

        for (String address : Arrays.asList(EVM, "0x" + EVM, "0X" + EVM.toUpperCase(Locale.ROOT))) {
            Wallet named = wallet(NAMED_EVM, address, () -> NumericUtil.hexToBytes(KEY));
            TxSignResult legacy = legacy().signTransaction(NAMED_ID.toString(), PASSWORD, named);
            TxSignResult typed = type2(NAMED_ID).signTransaction(NAMED_ID.toString(), PASSWORD, named);
            assertSameTransaction(legacy().sign(NAMED_ID, NumericUtil.hexToBytes(KEY)), legacy);
            assertSameTransaction(type2(NAMED_ID).sign(NAMED_ID, NumericUtil.hexToBytes(KEY)), typed);
        }

        Metadata metadata = metadata(NAMED_EVM);
        metadata.setSource(Metadata.FROM_MNEMONIC);
        Wallet encrypted = new Wallet(V3MnemonicKeystore.create(metadata, PASSWORD, Arrays.asList(
                "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".split(" ")),
                BIP44Util.ETHEREUM_PATH));
        // BIP-39's public all-zero entropy mnemonic, using the standard Ethereum path.
        assertEquals("9858effd232b4033e47d90003d41ec34ecaeda94", encrypted.getAddress());
        byte[] unlocked = encrypted.decryptMainKey(PASSWORD);
        try {
            assertSameTransaction(legacy().sign(NAMED_ID, unlocked),
                    legacy().signTransaction(NAMED_ID.toString(), PASSWORD, encrypted));
            assertSameTransaction(type2(NAMED_ID).sign(NAMED_ID, unlocked),
                    type2(NAMED_ID).signTransaction(NAMED_ID.toString(), PASSWORD, encrypted));
        } finally {
            Arrays.fill(unlocked, (byte) 0);
        }
    }

    @Test
    void genericEthereumKeystoreStillSignsOnExplicitEvmChainIds() {
        Wallet encrypted = new Wallet(V3Keystore.create(metadata(ChainType.ETHEREUM), PASSWORD, KEY));
        for (BigInteger chain : Arrays.asList(BigInteger.ONE, BigInteger.valueOf(50), NAMED_ID)) {
            assertSameTransaction(legacy().sign(chain, NumericUtil.hexToBytes(KEY)),
                    legacy().signTransaction(chain.toString(), PASSWORD, encrypted));
            assertSameTransaction(type2(chain).sign(chain, NumericUtil.hexToBytes(KEY)),
                    type2(chain).signTransaction(chain.toString(), PASSWORD, encrypted));
        }
        BigInteger maxTypedId = BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE);
        assertSameTransaction(type2(maxTypedId).sign(maxTypedId, NumericUtil.hexToBytes(KEY)),
                type2(maxTypedId).signTransaction(maxTypedId.toString(), PASSWORD, encrypted));
    }

    @Test
    void type2RequiresCanonicalExplicitChainBeforeLookingAtWallet() {
        for (String bad : Arrays.asList(null, "", "00", "+1", "-1", "01", "0x1", " 1", "1 ", "１", "2")) {
            assertThrows(IllegalArgumentException.class,
                    () -> type2(BigInteger.ONE).signTransaction(bad, PASSWORD, neverUnlock(ChainType.ETHEREUM, EVM)));
        }
    }

    @Test
    void evmPathsClearFailedUnlocksAndRejectMismatchedRecordedOwner() {
        byte[] legacyKey = NumericUtil.hexToBytes(KEY);
        byte[] modernKey = NumericUtil.hexToBytes(KEY);
        assertThrows(IllegalArgumentException.class, () -> legacy().signTransaction("1", PASSWORD,
                wallet(ChainType.ETHEREUM, OTHER_EVM, () -> legacyKey)));
        assertThrows(IllegalArgumentException.class, () -> type2(BigInteger.ONE).signTransaction("1", PASSWORD,
                wallet(ChainType.ETHEREUM, OTHER_EVM, () -> modernKey)));
        assertArrayEquals(new byte[32], legacyKey);
        assertArrayEquals(new byte[32], modernKey);
        byte[] invalidLength = {17, 42};
        assertThrows(IllegalArgumentException.class, () -> type2(BigInteger.ONE).signTransaction("1", PASSWORD,
                wallet(ChainType.ETHEREUM, EVM, () -> invalidLength)));
        assertArrayEquals(new byte[2], invalidLength);
        assertThrows(IllegalArgumentException.class, () -> type2(BigInteger.ONE).signTransaction("1", PASSWORD,
                wallet(ChainType.ETHEREUM, EVM, () -> null)));
    }

    @Test
    void tronAllLegacyEntryPointsRejectWrongFamilyOwnerAndChecksumBeforeUnlockOrRpc() {
        checkTronPreflight(TRON_BASE58, neverUnlock(ChainType.ETHEREUM, TRON_BASE58));
        checkTronPreflight(TRON_BASE58, neverUnlock(ChainType.SOLANA, TRON_BASE58));
        checkTronPreflight(TRON_BASE58, neverUnlock(null, TRON_BASE58));
        checkTronPreflight("41" + OTHER_EVM, neverUnlock(ChainType.TRON, TRON_HEX));
        checkTronPreflight(TRON_BASE58.substring(0, TRON_BASE58.length() - 1) + "D",
                neverUnlock(ChainType.TRON, TRON_HEX));
        checkTronPreflight(TRON_BASE58, neverUnlock(ChainType.TRON, "42" + EVM));
        checkTronPreflight(EVM, neverUnlock(ChainType.TRON, TRON_HEX));
    }

    @Test
    void tronAllLegacyEntryPointsClearMismatchedOrInvalidKeyBeforeAnyRpc() {
        for (int flow = 0; flow < 3; flow++) {
            byte[] wrong = NumericUtil.hexToBytes(KEY);
            wrong[31] = 2;
            byte[] invalid = {33, 22};
            int method = flow;
            assertThrows(IllegalArgumentException.class, () -> invokeTron(method, "0x" + TRON_HEX, "",
                    wallet(ChainType.TRON, TRON_BASE58, () -> wrong)));
            assertThrows(IllegalArgumentException.class, () -> invokeTron(method, TRON_BASE58, null,
                    wallet(ChainType.TRON, TRON_HEX, () -> invalid)));
            assertArrayEquals(new byte[32], wrong);
            assertArrayEquals(new byte[2], invalid);
        }
    }

    @Test
    void tronOwnershipUsesRealKeystoreAndMatchesBase58ChecksumAndRawHex() {
        Wallet wallet = new Wallet(V3Keystore.create(metadata(ChainType.TRON), PASSWORD, KEY));
        assertEquals(TRON_BASE58, wallet.getAddress());
        for (String from : Arrays.asList(TRON_BASE58, TRON_HEX, "0x" + TRON_HEX,
                "0X" + TRON_HEX.toUpperCase(Locale.ROOT))) {
            assertEquals(TRON_BASE58,
                    WalletSigningIdentity.requireTronKey(wallet, PASSWORD, from).toBase58CheckAddress());
            byte[] unlocked = NumericUtil.hexToBytes(KEY);
            Wallet withHexAddress = wallet(ChainType.TRON, TRON_HEX, () -> unlocked);
            assertEquals(TRON_BASE58,
                    WalletSigningIdentity.requireTronKey(withHexAddress, PASSWORD, from).toBase58CheckAddress());
            assertArrayEquals(new byte[32], unlocked);
        }
        for (int flow = 0; flow < 3; flow++) {
            int method = flow;
            // Sentinel stops execution at valid wallet unlock, before RPC or transaction signing.
            Wallet sentinel = wallet(ChainType.TRON, TRON_BASE58, () -> { throw new ReachedUnlock(); });
            assertThrows(ReachedUnlock.class, () -> invokeTron(method, "0x" + TRON_HEX, "legacy-unused", sentinel));
        }
    }

    private static class ReachedUnlock extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    private static void checkTronPreflight(String from, Wallet wallet) {
        for (int flow = 0; flow < 3; flow++) {
            int method = flow;
            assertThrows(IllegalArgumentException.class, () -> invokeTron(method, from, "", wallet));
        }
    }

    private static TxSignResult invokeTron(int flow, String owner, String legacyChainId, Wallet wallet) {
        if (flow == 0) {
            return new TronTransaction(owner, TRON_BASE58, 1L).signTransaction(legacyChainId, PASSWORD, wallet);
        }
        if (flow == 1) {
            return new TronTransaction(owner, TRON_BASE58, 1000000, 1L)
                    .signTrc10Transaction(legacyChainId, PASSWORD, wallet);
        }
        return new TronTransaction(owner, TRON_BASE58, TRON_BASE58, 1L)
                .signTrc20Transaction(legacyChainId, PASSWORD, wallet);
    }

    private static Metadata metadata(String type) {
        Metadata metadata = new Metadata();
        metadata.setChainType(type);
        metadata.setNetwork(Network.MAINNET);
        metadata.setSource(Metadata.FROM_PRIVATE);
        return metadata;
    }

    private static Wallet wallet(String type, String address, Supplier<byte[]> key) {
        Metadata metadata = metadata(type);
        return new Wallet(null) {
            @Override public Metadata getMetadata() { return metadata; }
            @Override public String getAddress() { return address; }
            @Override public byte[] decryptMainKey(String password) { return key.get(); }
        };
    }

    private static Wallet neverUnlock(String type, String address) {
        return wallet(type, address, () -> { throw new AssertionError("Invalid wallet reached the unlock path"); });
    }

    private static EthereumTransaction legacy() {
        return new EthereumTransaction(BigInteger.ZERO, BigInteger.ONE, BigInteger.valueOf(21_000),
                "0x" + OTHER_EVM, BigInteger.ONE, "");
    }

    private static Eip1559Transaction type2(BigInteger chain) {
        return new Eip1559Transaction(chain, BigInteger.ZERO, BigInteger.ONE, BigInteger.TEN,
                BigInteger.valueOf(21_000), "0x" + OTHER_EVM, BigInteger.ONE, "");
    }

    private static void assertSameTransaction(TxSignResult expected, TxSignResult actual) {
        assertEquals(expected.getSignedTx(), actual.getSignedTx());
        assertEquals(expected.getTxHash(), actual.getTxHash());
    }
}
