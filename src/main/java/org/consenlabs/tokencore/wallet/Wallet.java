package org.consenlabs.tokencore.wallet;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.bitcoinj.crypto.ChildNumber;
import org.bitcoinj.crypto.DeterministicKey;
import org.bitcoinj.crypto.HDKeyDerivation;
import org.consenlabs.tokencore.foundation.utils.MetaUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.keystore.*;
import org.consenlabs.tokencore.wallet.model.*;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;


public class Wallet {
    private IMTKeystore keystore;

    public IMTKeystore getKeystore() {
        return keystore;
    }

    public Wallet(IMTKeystore keystore) {
        this.keystore = keystore;
    }

    public String getId() {
        return this.keystore.getId();
    }

    public String getAddress() {
        return this.keystore.getAddress();
    }

    public Metadata getMetadata() {
        return keystore.getMetadata();
    }

    public String getEncXPub() {
        if (keystore instanceof HDMnemonicKeystore) {
            return ((HDMnemonicKeystore) keystore).getEncryptXPub();
        }
        return null;
    }

    public byte[] decryptMainKey(String password) {
        return keystore.decryptCiphertext(password);
    }

    MnemonicAndPath exportMnemonic(String password) {
        if (keystore instanceof EncMnemonicKeystore) {
            EncMnemonicKeystore encMnemonicKeystore = (EncMnemonicKeystore) keystore;
            String mnemonic = encMnemonicKeystore.decryptMnemonic(password);
            String path = encMnemonicKeystore.getMnemonicPath();
            return new MnemonicAndPath(mnemonic, path);
        }
        return null;
    }

    private static final ObjectMapper EXPORT_MAPPER = new ObjectMapper();

    static {
        EXPORT_MAPPER.addMixIn(IMTKeystore.class, V3Ignore.class);
    }

    String exportKeystore(String password) {
        if (keystore instanceof ExportableKeystore) {
            if (!keystore.verifyPassword(password)) {
                throw new TokenException(Messages.WALLET_INVALID_PASSWORD);
            }

            try {
                return EXPORT_MAPPER.writeValueAsString(keystore);
            } catch (Exception ex) {
                throw new TokenException(Messages.WALLET_INVALID, ex);
            }
        } else {
            throw new TokenException(Messages.CAN_NOT_EXPORT_MNEMONIC);
        }
    }

    public String exportPrivateKey(String password) {
        if (keystore instanceof V3Keystore || keystore instanceof V3MnemonicKeystore) {
            byte[] decrypted = keystore.decryptCiphertext(password);
            try {
                if (Metadata.FROM_WIF.equals(keystore.getMetadata().getSource())) {
                    return new String(decrypted, StandardCharsets.UTF_8);
                }
                if (ChainType.FILECOIN.equals(keystore.getMetadata().getChainType())) {
                    LinkedHashMap<String, String> keyInfo = new LinkedHashMap<>();
                    keyInfo.put("PrivateKey", Base64.getEncoder().encodeToString(decrypted));
                    keyInfo.put("Type", "secp256k1");
                    return NumericUtil.bytesToHex(EXPORT_MAPPER.writeValueAsBytes(keyInfo));
                }
                return NumericUtil.bytesToHex(decrypted);
            } catch (JsonProcessingException ex) {
                throw new TokenException(Messages.WALLET_INVALID, ex);
            } finally {
                Arrays.fill(decrypted, (byte) 0);
            }
        } else if (keystore instanceof HDMnemonicKeystore) {
            String xprv = new String(decryptMainKey(password), StandardCharsets.UTF_8);
            DeterministicKey xprvKey = DeterministicKey.deserializeB58(xprv, MetaUtil.getNetWork(keystore.getMetadata()));
            DeterministicKey accountKey = HDKeyDerivation.deriveChildKey(xprvKey, new ChildNumber(0, false));
            DeterministicKey externalChangeKey = HDKeyDerivation.deriveChildKey(accountKey, new ChildNumber(0, false));
            return NumericUtil.bigIntegerToHex(externalChangeKey.getPrivKey());
        }
        throw new TokenException(Messages.ILLEGAL_OPERATION);
    }

    boolean verifyPassword(String password) {
        return keystore.verifyPassword(password);
    }

    public byte[] decryptPrvKeyFor(String pubKey, String password) {
        if (!(keystore instanceof EOSKeystore)) {
            throw new TokenException("This method is only for EOS wallet!");
        }

        EOSKeystore eosKeystore = (EOSKeystore) keystore;
        return eosKeystore.decryptPrivateKeyFor(pubKey, password);
    }

    public String newReceiveAddress(int nextRecvIdx) {
        if (keystore instanceof HDMnemonicKeystore) {
            return ((HDMnemonicKeystore) keystore).newReceiveAddress(nextRecvIdx);
        } else {
            return keystore.getAddress();
        }
    }

    public long getCreatedAt() {
        return this.keystore.getMetadata().getTimestamp();
    }

    boolean hasMnemonic() {
        return this.keystore instanceof EncMnemonicKeystore;
    }

    public List<KeyPair> exportPrivateKeys(String password) {
        if (keystore instanceof EOSKeystore) {
            return ((EOSKeystore) keystore).exportPrivateKeys(password);
        } else if (keystore instanceof LegacyEOSKeystore) {
            return ((LegacyEOSKeystore) keystore).exportPrivateKeys(password);
        } else {
            throw new TokenException("Only eos wallet can export multi private keys");
        }
    }

    public void setAccountName(String accountName) {
        if (!(keystore instanceof EOSKeystore)) {
            throw new TokenException("Only EOS wallet can update account name!");
        }
        ((EOSKeystore) keystore).setAccountName(accountName);
    }

    public List<EOSKeystore.KeyPathPrivate> getKeyPathPrivates() {

        if (keystore instanceof EOSKeystore) {
            return ((EOSKeystore) keystore).getKeyPathPrivates();
        } else if (keystore instanceof LegacyEOSKeystore) {
            return Collections.emptyList();
        } else {
            throw new TokenException("Only EOS wallet can export all public keys!");
        }

    }

    boolean delete(String password) {
        return keystore.verifyPassword(password) && WalletManager.generateWalletFile(keystore.getId()).delete();
    }

}
