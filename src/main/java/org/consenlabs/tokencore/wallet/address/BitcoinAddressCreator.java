package org.consenlabs.tokencore.wallet.address;

import org.bitcoinj.core.Address;
import org.bitcoinj.core.Utils;
import org.bitcoinj.core.NetworkParameters;
import org.consenlabs.tokencore.foundation.crypto.LegacyUtxoKey;

public class BitcoinAddressCreator implements AddressCreator {
  private NetworkParameters networkParameters;

  public BitcoinAddressCreator(NetworkParameters networkParameters) {
    this.networkParameters = networkParameters;
  }

  @Override
  public String fromPrivateKey(String prvKeyHex) {
    if (prvKeyHex != null && (prvKeyHex.length() == 51 || prvKeyHex.length() == 52)) {
      try (LegacyUtxoKey.Wif wif = LegacyUtxoKey.decodeWif(networkParameters, prvKeyHex)) {
        return fromPublicKey(wif.publicKey());
      }
    }
    return fromPublicKey(LegacyUtxoKey.fromHex(prvKeyHex).publicKey(true));
  }

  @Override
  public String fromPrivateKey(byte[] prvKeyBytes) {
    return fromPublicKey(LegacyUtxoKey.fromRaw(prvKeyBytes).publicKey(true));
  }

  private String fromPublicKey(byte[] publicKey) {
    return new Address(networkParameters,Utils.sha256hash160(publicKey)).toBase58();
  }

}
