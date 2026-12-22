package org.consenlabs.tokencore.wallet.validators;

import org.consenlabs.tokencore.foundation.crypto.Secp256k1PrivateKey;
import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.TokenException;

import java.util.Arrays;


/**
 * Created by xyz on 2018/2/27.
 */

public final class PrivateKeyValidator implements Validator<String> {

  private final String privateKey;

  public PrivateKeyValidator(String prvKey) {
    this.privateKey = prvKey;
  }

  @Override
  public String validate() {
    byte[] bytes = validatedBytes(privateKey);
    Arrays.fill(bytes, (byte) 0);
    return privateKey;
  }

  /** Decode a canonical 32-byte key for wallet storage. Caller owns the returned bytes. */
  public static byte[] validatedBytes(String privateKey) {
    try {
      return Secp256k1PrivateKey.decodeHex(privateKey);
    } catch (IllegalArgumentException invalid) {
      throw new TokenException(Messages.PRIVATE_KEY_INVALID);
    }
  }
}
