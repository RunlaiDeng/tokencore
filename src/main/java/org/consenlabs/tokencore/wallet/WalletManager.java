package org.consenlabs.tokencore.wallet;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.MapperFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.google.common.base.Strings;
import com.google.common.io.CharSource;
import com.google.common.io.Files;
import org.bitcoinj.crypto.DeterministicKey;
import org.bitcoinj.wallet.DeterministicKeyChain;
import org.bitcoinj.wallet.DeterministicSeed;
import org.consenlabs.tokencore.foundation.utils.MnemonicUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.AddressCreatorManager;
import org.consenlabs.tokencore.wallet.address.EthereumAddressCreator;
import org.consenlabs.tokencore.wallet.address.SolanaAddressCreator;
import org.consenlabs.tokencore.wallet.chain.ChainFamily;
import org.consenlabs.tokencore.wallet.chain.ChainRegistry;
import org.consenlabs.tokencore.wallet.keystore.*;
import org.consenlabs.tokencore.wallet.model.*;
import org.consenlabs.tokencore.wallet.validators.PrivateKeyValidator;

import javax.annotation.Nullable;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.LinkOption;
import java.util.regex.Pattern;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

public class WalletManager {
    private static final Pattern KEYSTORE_ID = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,127}");
    private static final ConcurrentHashMap<String, IMTKeystore> keystoreMap = new ConcurrentHashMap<>();

    private static final ObjectMapper WRITE_MAPPER = new ObjectMapper();
    private static final ObjectMapper READ_MAPPER = new ObjectMapper();

    static {
        WRITE_MAPPER.setSerializationInclusion(JsonInclude.Include.NON_NULL);
        READ_MAPPER.configure(MapperFeature.ACCEPT_CASE_INSENSITIVE_PROPERTIES, true);
        READ_MAPPER.configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
        READ_MAPPER.configure(DeserializationFeature.FAIL_ON_MISSING_CREATOR_PROPERTIES, true);
    }

    public static KeystoreStorage storage;

    static Wallet createWallet(IMTKeystore keystore) {
        File file = generateWalletFile(keystore.getId());
        writeToFile(keystore, file);
        keystoreMap.put(keystore.getId(), keystore);
        return new Wallet(keystore);
    }

    public static ConcurrentHashMap<String, IMTKeystore> getKeyMap(){
        return keystoreMap;
    }

    public static void changePassword(String id, String oldPassword, String newPassword) {
        IMTKeystore keystore = mustFindKeystoreById(id);
        IMTKeystore newKeystore = (IMTKeystore) keystore.changePassword(oldPassword, newPassword);
        flushWallet(newKeystore, true);
    }

    public static String exportPrivateKey(String id, String password) {
        Wallet wallet = mustFindWalletById(id);
        return wallet.exportPrivateKey(password);
    }

    public static List<KeyPair> exportPrivateKeys(String id, String password) {
        Wallet wallet = mustFindWalletById(id);
        return wallet.exportPrivateKeys(password);
    }

    public static MnemonicAndPath exportMnemonic(String id, String password) {
        Wallet wallet = mustFindWalletById(id);
        return wallet.exportMnemonic(password);
    }

    public static String exportKeystore(String id, String password) {
        Wallet wallet = mustFindWalletById(id);
        return wallet.exportKeystore(password);
    }

    public static void removeWallet(String id, String password) {
        Wallet wallet = mustFindWalletById(id);
        if (!wallet.verifyPassword(password)) {
            throw new TokenException(Messages.WALLET_INVALID_PASSWORD);
        }
        if (wallet.delete(password)) {
            Identity.getCurrentIdentity().removeWallet(id);
            keystoreMap.remove(id);
        }
    }

    public static void clearKeystoreMap() {
        keystoreMap.clear();
    }

    public static Wallet importWalletFromKeystore(Metadata metadata, String keystoreContent, String password, boolean overwrite) {
        WalletKeystore importedKeystore = validateKeystore(keystoreContent, password, metadata.getChainType());

        if (metadata.getSource() == null)
            metadata.setSource(Metadata.FROM_KEYSTORE);

        String privateKey = NumericUtil.bytesToHex(importedKeystore.decryptCiphertext(password));
        try {
            if (ChainType.SOLANA.equals(metadata.getChainType())) {
                SolanaAddressCreator.decodeSeedHex(privateKey);
            } else {
                new PrivateKeyValidator(privateKey).validate();
            }
        } catch (TokenException ex) {
            if (Messages.PRIVATE_KEY_INVALID.equals(ex.getMessage())) {
                throw new TokenException(Messages.KEYSTORE_CONTAINS_INVALID_PRIVATE_KEY);
            } else {
                throw ex;
            }
        }
        return importWalletFromPrivateKey(metadata, privateKey, password, overwrite);
    }

    public static Wallet importWalletFromPrivateKey(Metadata metadata, String prvKeyHex, String password, boolean overwrite) {
        IMTKeystore keystore = V3Keystore.create(metadata, password, prvKeyHex);
        Wallet wallet = flushWallet(keystore, overwrite);
        Identity.getCurrentIdentity().addWallet(wallet);
        return wallet;
    }

    /**
     * Imports a verified, already-derived 32-byte Solana seed without an intermediate
     * secret hex string. The caller retains ownership of the byte array.
     * Requires an existing identity and never silently replaces a stored account.
     */
    public static Wallet importSolanaSeed(Metadata metadata, byte[] seed, String password) {
        Identity identity = Identity.getCurrentIdentity();
        if (identity == null) {
            throw new TokenException("Initialize the wallet identity before importing a Solana seed");
        }
        Wallet wallet = flushWallet(V3Keystore.createSolana(metadata, password, seed), false);
        identity.addWallet(wallet);
        return wallet;
    }

    /**
     * Just for import EOS wallet
     */
    public static Wallet importWalletFromPrivateKeys(Metadata metadata, String accountName, List<String> prvKeys, List<EOSKeystore.PermissionObject> permissions, String password, boolean overwrite) {
        IMTKeystore keystore = null;
        if (!ChainType.EOS.equalsIgnoreCase(metadata.getChainType())) {
            throw new TokenException("This method is only for importing EOS wallet");
        }
        keystore = EOSKeystore.create(metadata, password, accountName, prvKeys, permissions);
        return persistWallet(keystore, overwrite);
    }

    /**
     * use the importWalletFromPrivateKeys
     */
    @Deprecated
    public static Wallet importWalletFromPrivateKey(Metadata metadata, String accountName, String prvKeyHex, String password, boolean overwrite) {
        IMTKeystore keystore = LegacyEOSKeystore.create(metadata, accountName, password, prvKeyHex);
        return persistWallet(keystore, overwrite);
    }


    /**
     * import wallet from mnemonic
     *
     * @param metadata
     * @param accountName only for EOS
     * @param mnemonic
     * @param path
     * @param permissions only for EOS
     * @param password
     * @param overwrite
     * @return
     */
    public static Wallet importWalletFromMnemonic(Metadata metadata, @Nullable String accountName, String mnemonic, String path, @Nullable List<EOSKeystore.PermissionObject> permissions, String password, boolean overwrite) {

        if (metadata.getSource() == null)
            metadata.setSource(Metadata.FROM_MNEMONIC);
        IMTKeystore keystore = null;
        List<String> mnemonicCodes = MnemonicUtil.toMnemonicCodes(mnemonic);
        MnemonicUtil.validateMnemonics(mnemonicCodes);
        ChainFamily family = ChainRegistry.getInstance().resolveFamily(metadata.getChainType());
        switch (family) {
            case EVM:
            case TRON:
            case FILECOIN:
                keystore = V3MnemonicKeystore.create(metadata, password, mnemonicCodes, path);
                break;
            case BITCOIN_STYLE_UTXO:
                keystore = HDMnemonicKeystore.create(metadata, password, mnemonicCodes, path);
                break;
            case EOS:
                keystore = EOSKeystore.create(metadata, password, accountName, mnemonicCodes, path, permissions);
                break;
            default:
                throw new TokenException(String.format("Mnemonic import not supported for chain: %s", metadata.getChainType()));
        }

        return persistWallet(keystore, overwrite);
    }

    public static Wallet importWalletFromMnemonic(Metadata metadata, String mnemonic, String path, String password, boolean overwrite) {
        return importWalletFromMnemonic(metadata, null, mnemonic, path, null, password, overwrite);
    }

    public static Wallet findWalletByPrivateKey(String chainType, String network, String privateKey, String segWit) {
        if (ChainRegistry.getInstance().isRegisteredEvm(chainType)) {
            new PrivateKeyValidator(privateKey).validate();
        }
        Network net = new Network(network);
        String address = AddressCreatorManager.getInstance(chainType, net.isMainnet(), segWit).fromPrivateKey(privateKey);
        return findWalletByAddress(chainType, address);
    }

    public static Wallet findWalletByKeystore(String chainType, String keystoreContent, String password) {
        WalletKeystore walletKeystore = validateKeystore(keystoreContent, password, chainType);

        byte[] prvKeyBytes = walletKeystore.decryptCiphertext(password);
        Metadata metadata = ((IMTKeystore) walletKeystore).getMetadata();
        String address = deriveAddressByChain(chainType, metadata, prvKeyBytes);
        return findWalletByAddress(chainType, address);
    }

    public static Wallet findWalletByMnemonic(String chainType, String network, String mnemonic, String path, String segWit) {
        if (ChainType.SOLANA.equalsIgnoreCase(chainType)) {
            throw new TokenException("Use SolanaKeyMaterial with the original path and passphrase, then look up the exact address");
        }
        List<String> mnemonicCodes = MnemonicUtil.toMnemonicCodes(mnemonic);
        MnemonicUtil.validateMnemonics(mnemonicCodes);
        DeterministicSeed seed = new DeterministicSeed(mnemonicCodes, null, "", 0L);
        DeterministicKeyChain keyChain = DeterministicKeyChain.builder().seed(seed).build();
        if (Strings.isNullOrEmpty(path)) {
            throw new TokenException(Messages.INVALID_MNEMONIC_PATH);
        }

        if (isBitcoinFamily(chainType)) {
            path += "/0/0";
        }

        DeterministicKey key = keyChain.getKeyByPath(BIP44Util.generatePath(path), true);
        Network net = new Network(network);
        String address = AddressCreatorManager.getInstance(chainType, net.isMainnet(), segWit).fromPrivateKey(key.getPrivateKeyAsHex());
        return findWalletByAddress(chainType, address);
    }

    public static Wallet switchBTCWalletMode(String id, String password, String model) {
        Wallet wallet = mustFindWalletById(id);
        // !!! Warning !!! You must verify password before you write content to keystore
        if (!wallet.getMetadata().getChainType().equalsIgnoreCase(ChainType.BITCOIN))
            throw new TokenException("Only Bitcoin wallets can switch SegWit mode");
        Metadata metadata = wallet.getMetadata().clone();
        if (metadata.getSegWit().equalsIgnoreCase(model)) {
            return wallet;
        }

        metadata.setSegWit(model);
        IMTKeystore keystore;
        if (wallet.hasMnemonic()) {

            MnemonicAndPath mnemonicAndPath = wallet.exportMnemonic(password);
            String path = BIP44Util.getBTCMnemonicPath(model, metadata.isMainNet());
            List<String> mnemonicCodes = MnemonicUtil.toMnemonicCodes(mnemonicAndPath.getMnemonic());
            keystore = new HDMnemonicKeystore(metadata, password, mnemonicCodes, path, wallet.getId());
        } else {
            String prvKey = wallet.exportPrivateKey(password);
            keystore = new V3Keystore(metadata, password, prvKey, wallet.getId());

        }
        flushWallet(keystore, false);
        keystoreMap.put(wallet.getId(), keystore);
        return new Wallet(keystore);
    }

    public static Wallet setAccountName(String id, String accountName) {
        Wallet wallet = mustFindWalletById(id);
        wallet.setAccountName(accountName);
        return persistWallet(wallet.getKeystore(), true);
    }

    static Wallet findWalletById(String id) {
        IMTKeystore keystore = keystoreMap.get(id);
        if (keystore != null) {
            return new Wallet(keystore);
        } else {
            return null;
        }
    }

    public static Wallet mustFindWalletById(String id) {
        IMTKeystore keystore = keystoreMap.get(id);
        if (keystore == null) throw new TokenException(Messages.WALLET_NOT_FOUND);
        return new Wallet(keystore);
    }


    static File generateWalletFile(String walletID) {
        if (!isWalletId(walletID)) {
            throw new TokenException(Messages.WALLET_INVALID_KEYSTORE);
        }
        return new File(getDefaultKeyDirectory(), walletID + ".json");
    }


    private static boolean isWalletId(String walletID) {
        return walletID != null && KEYSTORE_ID.matcher(walletID).matches()
                && !"identity".equalsIgnoreCase(walletID);
    }

    static File getDefaultKeyDirectory() {
        KeystoreStorage configured = storage;
        File root = configured == null ? null : configured.getKeystoreDir();
        if (root == null) {
            throw new TokenException("Configure WalletManager.storage before loading a wallet");
        }
        File directory = new File(root, "wallets");
        try {
            java.nio.file.Files.createDirectories(directory.toPath());
            if (!java.nio.file.Files.isDirectory(directory.toPath(), LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Keystore directory must be a real directory");
            }
            return directory;
        } catch (IOException ex) {
            throw new TokenException(Messages.WALLET_STORE_FAIL, ex);
        }
    }

    static boolean cleanKeystoreDirectory() {
        return deleteDir(getDefaultKeyDirectory());
    }

    private static Wallet persistWallet(IMTKeystore keystore, boolean overwrite) {
        Wallet wallet = flushWallet(keystore, overwrite);
        Identity.getCurrentIdentity().addWallet(wallet);
        return wallet;
    }

    private static IMTKeystore findKeystoreByAddress(String type, String address) {
        if (Strings.isNullOrEmpty(address)) return null;

        for (IMTKeystore keystore : keystoreMap.values()) {

            if (Strings.isNullOrEmpty(keystore.getAddress())) {
                continue;
            }

            if (keystore.getMetadata().getChainType().equals(type) && keystore.getAddress().equals(address)) {
                return keystore;
            }
        }

        return null;
    }

    public static Wallet findWalletByAddress(String type, String address) {
        IMTKeystore keystore = findKeystoreByAddress(type, address);
        if (keystore != null) {
            return new Wallet(keystore);
        }
        return null;
    }


    private static Wallet flushWallet(IMTKeystore keystore, boolean overwrite) {

        IMTKeystore existsKeystore = findKeystoreByAddress(keystore.getMetadata().getChainType(), keystore.getAddress());
        if (existsKeystore != null) {
            if (!overwrite) {
                throw new TokenException(Messages.WALLET_EXISTS);
            } else {
                keystore.setId(existsKeystore.getId());
            }
        }

        File file = generateWalletFile(keystore.getId());
        writeToFile(keystore, file);
        keystoreMap.put(keystore.getId(), keystore);
        return new Wallet(keystore);
    }

    static void writeToFile(Keystore keyStore, File destination) {
        try {
            KeystoreFiles.write(WRITE_MAPPER, keyStore, destination.toPath());
        } catch (IOException ex) {
            throw new TokenException(Messages.WALLET_STORE_FAIL, ex);
        }
    }

    private static boolean deleteDir(File dir) {
        if (java.nio.file.Files.isDirectory(dir.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            String[] children = dir.list();
            if (children != null) {
                for (String child : children) {
                    if (!deleteDir(new File(dir, child))) {
                        return false;
                    }
                }
            }
        }
        return dir.delete();
    }

    private static V3Keystore validateKeystore(String keystoreContent, String password, String chainType) {
        V3Keystore importedKeystore = unmarshalKeystore(keystoreContent, V3Keystore.class);
        if (Strings.isNullOrEmpty(importedKeystore.getAddress()) || importedKeystore.getCrypto() == null) {
            throw new TokenException(Messages.WALLET_INVALID_KEYSTORE);
        }

        importedKeystore.getCrypto().validate();

        if (!importedKeystore.verifyPassword(password))
            throw new TokenException(Messages.MAC_UNMATCH);

        byte[] prvKey = importedKeystore.decryptCiphertext(password);
        Metadata metadata = importedKeystore.getMetadata();
        String derivedAddress = deriveAddressByChain(chainType, metadata, prvKey);
        if (isEvmFamily(chainType)) {
            if (Strings.isNullOrEmpty(derivedAddress) || !derivedAddress.equalsIgnoreCase(importedKeystore.getAddress())) {
                throw new TokenException(Messages.PRIVATE_KEY_ADDRESS_NOT_MATCH);
            }
        }
        if (ChainType.SOLANA.equals(chainType) && !derivedAddress.equals(importedKeystore.getAddress())) {
            throw new TokenException(Messages.PRIVATE_KEY_ADDRESS_NOT_MATCH);
        }
        return importedKeystore;
    }

    private static String deriveAddressByChain(String chainType, Metadata metadata, byte[] prvKey) {
        boolean isMainnet = metadata != null && metadata.isMainNet();
        String segWit = metadata == null ? Metadata.NONE : metadata.getSegWit();

        if (isEvmFamily(chainType)) {
            return new EthereumAddressCreator().fromPrivateKey(prvKey);
        }

        return AddressCreatorManager.getInstance(chainType, isMainnet, segWit).fromPrivateKey(prvKey);
    }


    private static boolean isBitcoinFamily(String chainType) {
        return ChainRegistry.getInstance().isRegisteredUtxo(chainType);
    }
    private static boolean isEvmFamily(String chainType) {
        return ChainRegistry.getInstance().isRegisteredEvm(chainType);
    }

    private static IMTKeystore mustFindKeystoreById(String id) {
        IMTKeystore keystore = keystoreMap.get(id);
        if (keystore == null) {
            throw new TokenException(Messages.WALLET_NOT_FOUND);
        }

        return keystore;
    }

    private static <T extends WalletKeystore> T unmarshalKeystore(String keystoreContent, Class<T> clazz) {
        try {
            return READ_MAPPER.readValue(keystoreContent, clazz);
        } catch (IOException ex) {
            throw new TokenException(Messages.WALLET_INVALID_KEYSTORE, ex);
        }
    }

    public static void scanWallets() {
        File directory = getDefaultKeyDirectory();

        keystoreMap.clear();
        File[] files = directory.listFiles();
        if (files == null) {
            return;
        }
        for (File file : files) {
            if (!file.getName().startsWith(".") && !file.getName().startsWith("identity")
                    && java.nio.file.Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS)) {
                try {
                    IMTKeystore keystore = null;
                    CharSource charSource = Files.asCharSource(file, StandardCharsets.UTF_8);
                    String jsonContent = charSource.read();
                    JsonNode json = READ_MAPPER.readTree(jsonContent);
                    int version = json.path("version").asInt(-1);
                    if (version == 3) {
                        if (json.has("encMnemonic")) {
                            keystore = unmarshalKeystore(jsonContent, V3MnemonicKeystore.class);
                        } else if (ChainType.EOS.equals(json.path("imTokenMeta").path("chainType").asText())) {
                            keystore = unmarshalKeystore(jsonContent, LegacyEOSKeystore.class);
                        } else {
                            keystore = unmarshalKeystore(jsonContent, V3Keystore.class);
                        }
                    } else if (version == 1) {
                        keystore = unmarshalKeystore(jsonContent, V3Keystore.class);
                    } else if (version == 44) {
                        keystore = unmarshalKeystore(jsonContent, HDMnemonicKeystore.class);
                    } else if (version == 10001) {
                        keystore = unmarshalKeystore(jsonContent, EOSKeystore.class);
                    }

                    if (keystore != null && isWalletId(keystore.getId())) {
                        keystoreMap.put(keystore.getId(), keystore);
                    }
                } catch (Exception ignored) {
                }
            }
        }
    }

    private WalletManager() {
    }

}
