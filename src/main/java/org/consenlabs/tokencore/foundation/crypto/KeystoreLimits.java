package org.consenlabs.tokencore.foundation.crypto;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.TokenException;

/** Input validation for this SDK's interoperable, bounded keystore profiles. */
final class KeystoreLimits {
  static final int MAX_PBKDF2_WORK = 2_000_000;
  static final int MAX_SCRYPT_ORDER = 262_144;
  static final int MAX_SCRYPT_FACTOR = 32;
  static final long MAX_SCRYPT_ROM_BYTES = 256L * 1024 * 1024;
  static final long MAX_SCRYPT_WORK = 4_194_304;
  static final int MAX_DERIVED_BYTES = 64;
  static final int MAX_SALT_BYTES = 1024;
  static final int MAX_CIPHERTEXT_BYTES = 1024 * 1024;
  static final int MAC_BYTES = 32;

  private KeystoreLimits() {
  }

  static boolean validHex(String value, int minBytes, int maxBytes) {
    if (value == null) {
      return false;
    }
    int offset = prefixLength(value);
    int chars = value.length() - offset;
    if ((chars & 1) != 0 || chars < minBytes * 2 || chars > maxBytes * 2) {
      return false;
    }
    for (int i = offset; i < value.length(); i++) {
      char ch = value.charAt(i);
      if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F'))) {
        return false;
      }
    }
    return true;
  }

  static byte[] decodeHex(String value) {
    return NumericUtil.hexToBytes(value.substring(prefixLength(value)));
  }

  private static int prefixLength(String value) {
    return value.startsWith("0x") || value.startsWith("0X") ? 2 : 0;
  }

  static void requireCommonKdf(int dklen, String salt) {
    if (dklen < KDFParams.DK_LEN || dklen > MAX_DERIVED_BYTES || !validHex(salt, 1, MAX_SALT_BYTES)) {
      throw new TokenException(Messages.KDF_PARAMS_INVALID);
    }
  }
}
