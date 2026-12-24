package org.consenlabs.tokencore.wallet.keystore;

import com.google.common.base.Strings;
import org.bitcoinj.core.NetworkParameters;
import org.consenlabs.tokencore.foundation.crypto.Crypto;
import org.consenlabs.tokencore.foundation.utils.MetaUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.address.*;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.TokenException;
import org.consenlabs.tokencore.wallet.validators.PrivateKeyValidator;
import org.consenlabs.tokencore.wallet.validators.WIFValidator;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.UUID;

/**
 * Created by xyz on 2018/2/5.
 */

public class V3Keystore extends IMTKeystore implements ExportableKeystore {
    public static final int VERSION = 3;

    public V3Keystore() {
    }

    public static V3Keystore create(Metadata metadata, String password, String prvKeyHex) {
        return new V3Keystore(metadata, password, prvKeyHex, "");
    }

    public V3Keystore(Metadata metadata, String password, String prvKeyHex, String id) {
        byte[] prvKeyBytes;
        if (metadata.getChainType().equals(ChainType.BITCOIN) ||
                metadata.getChainType().equals(ChainType.LITECOIN) ||
                metadata.getChainType().equals(ChainType.DASH) ||
                metadata.getChainType().equals(ChainType.DOGECOIN) ||
                metadata.getChainType().equals(ChainType.BITCOINCASH) ||
                metadata.getChainType().equals(ChainType.BITCOINSV)) {
            NetworkParameters network = MetaUtil.getNetWork(metadata);
            prvKeyBytes = prvKeyHex.getBytes();
            new WIFValidator(prvKeyHex, network).validate();
            if (Metadata.P2WPKH.equals(metadata.getSegWit())) {
                this.address = new SegWitBitcoinAddressCreator(network).fromPrivateKey(prvKeyHex);
            } else {
                this.address = new BitcoinAddressCreator(network).fromPrivateKey(prvKeyHex);
            }
        } else if (metadata.getChainType().equals(ChainType.ETHEREUM)) {
            prvKeyBytes = PrivateKeyValidator.validatedBytes(prvKeyHex);
            this.address = new EthereumAddressCreator().fromPrivateKey(prvKeyBytes);
        } else if (metadata.getChainType().equals(ChainType.TRON)) {
            prvKeyBytes = PrivateKeyValidator.validatedBytes(prvKeyHex);
            this.address = new TronAddressCreator().fromPrivateKey(prvKeyBytes);
        } else if (ChainType.SOLANA.equals(metadata.getChainType())) {
            prvKeyBytes = SolanaAddressCreator.decodeSeedHex(prvKeyHex);
            this.address = new SolanaAddressCreator().fromPrivateKey(prvKeyBytes);
        } else if (metadata.getChainType().equals(ChainType.FILECOIN)) {
            prvKeyBytes = PrivateKeyValidator.validatedBytes(prvKeyHex);
            this.address = new FilecoinAddressCreator().fromPrivateKey(prvKeyBytes);
        } else {
            throw new TokenException(String.format("Unsupported chain type for V3Keystore: %s", metadata.getChainType()));
        }
        try {
            initialize(metadata, password, prvKeyBytes, id);
        } finally {
            Arrays.fill(prvKeyBytes, (byte) 0);
        }
    }

    /**
     * Stores the already-derived Solana seed in the existing V3 format.
     * The caller owns and clears the seed; a mnemonic or CLI export is never stored.
     */
    public static V3Keystore createSolana(Metadata metadata, String password, byte[] seed) {
        if (metadata == null || !ChainType.SOLANA.equals(metadata.getChainType())) {
            throw new IllegalArgumentException("Solana keystore requires SOLANA metadata");
        }
        V3Keystore keystore = new V3Keystore();
        keystore.address = new SolanaAddressCreator().fromPrivateKey(seed);
        keystore.initialize(metadata, password, seed, "");
        return keystore;
    }

    private void initialize(Metadata metadata, String password, byte[] keyBytes, String id) {
        this.crypto = Crypto.createPBKDF2Crypto(password, keyBytes);
        metadata.setWalletType(Metadata.V3);
        this.metadata = metadata;
        this.version = VERSION;
        this.id = Strings.isNullOrEmpty(id) ? UUID.randomUUID().toString() : id;
    }


    @Override
    public Keystore changePassword(String oldPassword, String newPassword) {
        if (metadata == null || metadata.getChainType() == null || crypto == null || (version != 1 && version != VERSION)) {
            throw new TokenException(Messages.WALLET_INVALID_KEYSTORE);
        }
        RotationIdentity.requireLegacyMetadata(metadata, Metadata.V3);
        String chain = metadata.getChainType();
        boolean utxo = ChainType.BITCOIN.equals(chain) || ChainType.LITECOIN.equals(chain)
                || ChainType.DASH.equals(chain) || ChainType.DOGECOIN.equals(chain)
                || ChainType.BITCOINCASH.equals(chain) || ChainType.BITCOINSV.equals(chain);
        boolean wif = Metadata.FROM_WIF.equals(metadata.getSource());
        if (utxo != wif) {
            // The public raw-wallet export/signing format is determined by this
            // metadata. Never reinterpret contradictory historical records.
            throw new TokenException(Messages.WALLET_INVALID_KEYSTORE);
        }
        byte[] decrypted = crypto.decrypt(oldPassword);
        byte[] rebuiltKey = null;
        try {
            String key = wif ? new String(decrypted) : NumericUtil.bytesToHex(decrypted);
            V3Keystore rebuilt = new V3Keystore(metadata.clone(), newPassword, key, id);
            rebuiltKey = rebuilt.decryptCiphertext(newPassword);
            if (!MessageDigest.isEqual(decrypted, rebuiltKey)) {
                throw new TokenException(Messages.WALLET_INVALID_KEYSTORE);
            }
            RotationIdentity.requireSameAddress(metadata, address, rebuilt.address);
            rebuilt.address = address;
            rebuilt.metadata = metadata.clone();
            rebuilt.version = version;
            return rebuilt;
        } finally {
            Arrays.fill(decrypted, (byte) 0);
            if (rebuiltKey != null) Arrays.fill(rebuiltKey, (byte) 0);
        }
    }
}
