package org.consenlabs.tokencore.foundation.crypto;

import com.lambdaworks.crypto.SCrypt;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.TokenException;

import java.security.GeneralSecurityException;

/**
 * Created by xyz on 2018/2/3.
 */

public class SCryptCrypto extends Crypto<SCryptParams> {
  static final String SCRYPT = "scrypt";


  public SCryptCrypto() {
    super();
    this.kdf = SCRYPT;
  }

  public static SCryptCrypto createSCryptCrypto() {
    SCryptCrypto crypto = new SCryptCrypto();
    byte[] salt = NumericUtil.generateRandomBytes(SALT_LENGTH);
    SCryptParams params = SCryptParams.createSCryptParams();
    params.setSalt(NumericUtil.bytesToHex(salt));
    crypto.kdfparams = params;
    return crypto;
  }

  @Override
  public byte[] generateDerivedKey(byte[] password) {
    SCryptParams params = this.kdfparams;
    params.validate();
    byte[] salt = KeystoreLimits.decodeHex(params.getSalt());
    try {
      // The pinned bitcoinj dependency also supports historical Web3 scrypt r=1 files.
      return SCrypt.scrypt(password, salt, params.getN(), params.getR(), params.getP(), params.getDklen());
    } catch (GeneralSecurityException e) {
      throw new TokenException(Messages.SCRYPT_PARAMS_INVALID, e);
    }
  }

}
