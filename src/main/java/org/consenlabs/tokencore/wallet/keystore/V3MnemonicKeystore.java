package org.consenlabs.tokencore.wallet.keystore;

import com.google.common.base.Joiner;
import com.google.common.base.Strings;
import org.bitcoinj.crypto.ChildNumber;
import org.bitcoinj.wallet.DeterministicKeyChain;
import org.bitcoinj.wallet.DeterministicSeed;
import org.consenlabs.tokencore.foundation.crypto.Crypto;
import org.consenlabs.tokencore.foundation.crypto.EncPair;
import org.consenlabs.tokencore.foundation.utils.DateUtil;
import org.consenlabs.tokencore.foundation.utils.MnemonicUtil;
import org.consenlabs.tokencore.wallet.address.AddressCreatorManager;
import org.consenlabs.tokencore.wallet.model.BIP44Util;
import org.consenlabs.tokencore.wallet.model.Metadata;
import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.TokenException;

import java.security.MessageDigest;

import java.util.Arrays;
import java.util.List;
import java.util.UUID;

/**
 * Created by xyz on 2018/2/5.
 */

public class V3MnemonicKeystore extends IMTKeystore implements EncMnemonicKeystore, ExportableKeystore {
  private static final int VERSION = 3;
  private EncPair encMnemonic;
  private String mnemonicPath;

  @Override
  public EncPair getEncMnemonic() {
    return encMnemonic;
  }

  @Override
  public void setEncMnemonic(EncPair encMnemonic) {
    this.encMnemonic = encMnemonic;
  }

  @Override
  public String getMnemonicPath() {
    return this.mnemonicPath;
  }

  public void setMnemonicPath(String mnemonicPath) {
    this.mnemonicPath = mnemonicPath;
  }

  public V3MnemonicKeystore() {
    super();
  }

  public static V3MnemonicKeystore create(Metadata metadata, String password, List<String> mnemonicCodes, String path) {
    return new V3MnemonicKeystore(metadata, password, mnemonicCodes, path, "");
  }


  private V3MnemonicKeystore(Metadata metadata, String password, List<String> mnemonicCodes, String path, String id) {
    MnemonicUtil.validateMnemonics(mnemonicCodes);
    DeterministicSeed seed = new DeterministicSeed(mnemonicCodes, null, "", 0L);
    DeterministicKeyChain keyChain = DeterministicKeyChain.builder().seed(seed).build();

    this.mnemonicPath = path;
    List<ChildNumber> zeroPath = BIP44Util.generatePath(path);

    byte[] prvKeyBytes = keyChain.getKeyByPath(zeroPath, true).getPrivKeyBytes();
    this.crypto = Crypto.createPBKDF2CryptoWithKDFCached(password, prvKeyBytes);
    this.encMnemonic = crypto.deriveEncPair(password, Joiner.on(" ").join(mnemonicCodes).getBytes());
    this.crypto.clearCachedDerivedKey();

    this.address = AddressCreatorManager.getInstance(metadata.getChainType(), metadata.isMainNet(), metadata.getSegWit()).fromPrivateKey(prvKeyBytes);
    metadata.setTimestamp(DateUtil.getUTCTime());
    metadata.setWalletType(Metadata.V3);
    this.metadata = metadata;
    this.version = VERSION;
    this.id = Strings.isNullOrEmpty(id) ? UUID.randomUUID().toString() : id;
  }



  @Override
  public Keystore changePassword(String oldPassword, String newPassword) {
    // Reject inconsistent mnemonic/path metadata, rather than silently
    // switching to a different private key as part of a password change.
    if (metadata == null || metadata.getChainType() == null || getCrypto() == null
        || getEncMnemonic() == null || mnemonicPath == null || version != VERSION
        || Metadata.FROM_WIF.equals(metadata.getSource())) {
      throw new TokenException(Messages.WALLET_INVALID_KEYSTORE);
    }
    RotationIdentity.requireLegacyMetadata(metadata, Metadata.V3);
    byte[] primary = getCrypto().decrypt(oldPassword);
    byte[] mnemonicBytes = null;
    byte[] rebuiltPrimary = null;
    try {
      mnemonicBytes = getCrypto().decryptEncPair(oldPassword, this.getEncMnemonic());
      List<String> mnemonicCodes = MnemonicUtil.toMnemonicCodes(new String(mnemonicBytes));
      V3MnemonicKeystore rebuilt = new V3MnemonicKeystore(this.metadata.clone(), newPassword,
          mnemonicCodes, this.mnemonicPath, this.id);
      rebuiltPrimary = rebuilt.decryptCiphertext(newPassword);
      if (!MessageDigest.isEqual(primary, rebuiltPrimary)) {
        throw new TokenException(Messages.WALLET_INVALID_KEYSTORE);
      }
      RotationIdentity.requireSameAddress(metadata, this.address, rebuilt.address);
      rebuilt.address = address;
      rebuilt.metadata = metadata.clone();
      // Re-encrypt the actual historical mnemonic bytes, rather than
      // silently normalizing their spelling or separating whitespace.
      rebuilt.encMnemonic = rebuilt.crypto.deriveEncPair(newPassword, mnemonicBytes);
      return rebuilt;
    } finally {
      Arrays.fill(primary, (byte) 0);
      if (mnemonicBytes != null) Arrays.fill(mnemonicBytes, (byte) 0);
      if (rebuiltPrimary != null) Arrays.fill(rebuiltPrimary, (byte) 0);
    }
  }
}
