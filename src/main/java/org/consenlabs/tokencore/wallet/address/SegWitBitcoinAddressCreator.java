package org.consenlabs.tokencore.wallet.address;

import org.bitcoinj.core.*;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.foundation.crypto.LegacyUtxoKey;
import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.TokenException;

public class SegWitBitcoinAddressCreator implements AddressCreator {
  private NetworkParameters networkParameters;

  public SegWitBitcoinAddressCreator(NetworkParameters networkParameters) {
    this.networkParameters = networkParameters;
  }

  @Override
  public String fromPrivateKey(String prvKeyHex) {
    if (prvKeyHex != null && (prvKeyHex.length() == 51 || prvKeyHex.length() == 52)) {
      try (LegacyUtxoKey.Wif wif = LegacyUtxoKey.decodeWif(networkParameters,prvKeyHex)) {
        if (!wif.compressed()) {
          throw new TokenException(Messages.SEGWIT_NEEDS_COMPRESS_PUBLIC_KEY);
        }
        return calcSegWitAddress(Utils.sha256hash160(wif.publicKey()));
      }
    }
    return calcSegWitAddress(Utils.sha256hash160(LegacyUtxoKey.fromHex(prvKeyHex).publicKey(true)));
  }

  @Override
  public String fromPrivateKey(byte[] prvKeyBytes) {
    return calcSegWitAddress(Utils.sha256hash160(LegacyUtxoKey.fromRaw(prvKeyBytes).publicKey(true)));
  }

  private String calcSegWitAddress(byte[] pubKeyHash) {
    String redeemScript = String.format("0x0014%s", NumericUtil.bytesToHex(pubKeyHash));
    return Address.fromP2SHHash(networkParameters, Utils.sha256hash160(NumericUtil.hexToBytes(redeemScript))).toBase58();
  }

  public Address fromPrivateKey(ECKey ecKey) {
    String redeemScript = String.format("0x0014%s", NumericUtil.bytesToHex(ecKey.getPubKeyHash()));
    return Address.fromP2SHHash(networkParameters, Utils.sha256hash160(NumericUtil.hexToBytes(redeemScript)));
  }

}
