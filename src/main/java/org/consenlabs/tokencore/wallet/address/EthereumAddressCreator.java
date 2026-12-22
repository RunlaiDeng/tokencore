package org.consenlabs.tokencore.wallet.address;

import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.crypto.Secp256k1PrivateKey;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.math.BigInteger;
import java.util.Arrays;


public class EthereumAddressCreator implements AddressCreator {

  private static final int PUBLIC_KEY_SIZE = 64;
  private static final int PUBLIC_KEY_LENGTH_IN_HEX = PUBLIC_KEY_SIZE << 1;
  private static final int ADDRESS_LENGTH = 20;
  private static final int ADDRESS_LENGTH_IN_HEX = ADDRESS_LENGTH << 1;


  public String fromPublicKey(BigInteger publicKey) {
    byte[] pubKeyBytes = NumericUtil.bigIntegerToBytesWithZeroPadded(publicKey, PUBLIC_KEY_SIZE);
    return publicKeyToAddress(pubKeyBytes);
  }

  private String publicKeyToAddress(byte[] pubKeyBytes) {
    byte[] hashedBytes = Hash.keccak256(pubKeyBytes);
    byte[] addrBytes = Arrays.copyOfRange(hashedBytes, hashedBytes.length - 20, hashedBytes.length);
    return NumericUtil.bytesToHex(addrBytes);
  }

  @Override
  public String fromPrivateKey(String prvKeyHex) {
    return fromSecpKey(Secp256k1PrivateKey.fromHex(prvKeyHex));
  }

  @Override
  public String fromPrivateKey(byte[] prvKeyBytes) {
    return fromSecpKey(new Secp256k1PrivateKey(prvKeyBytes));
  }

  private String fromSecpKey(Secp256k1PrivateKey key) {
    byte[] pubKeyBytes = key.publicKey(false);
    return publicKeyToAddress(Arrays.copyOfRange(pubKeyBytes, 1, pubKeyBytes.length));
  }
}
