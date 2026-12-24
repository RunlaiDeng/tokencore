package org.consenlabs.tokencore.wallet.transaction;

import org.bitcoinj.core.Base58;
import org.bitcoinj.core.ECKey;
import org.bitcoinj.core.Sha256Hash;
import org.bouncycastle.crypto.digests.RIPEMD160Digest;
import org.consenlabs.tokencore.foundation.crypto.Secp256k1PrivateKey;
import org.consenlabs.tokencore.foundation.utils.ByteUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.model.TokenException;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Legacy public EOS K1 raw-digest signing API, using the maintained provider. */
public class EOSSign {

  @Deprecated
  public static String sign(byte[] dataSha256, String wif) {
    if (wif == null) {
      throw new IllegalArgumentException("Expected an EOS K1 WIF");
    }
    EOSKey decoded = EOSKey.fromWIF(wif);
    byte[] privateKey = decoded.getPrivateKey();
    try {
      if (decoded.getVersion() != 128 || privateKey.length != 32) {
        throw new IllegalArgumentException("Expected an uncompressed EOS K1 WIF");
      }
      return sign(dataSha256, privateKey);
    } finally {
      Arrays.fill(privateKey, (byte) 0);
    }
  }

  public static String sign(byte[] dataSha256, byte[] prvKey) {
    Sha256Hash digest = Sha256Hash.wrap(dataSha256);
    Secp256k1PrivateKey key = new Secp256k1PrivateKey(prvKey);
    BigInteger[] components = key.signAntelopeK1Digest(digest.getBytes());
    ECKey.ECDSASignature signature = new ECKey.ECDSASignature(components[0], components[1]);
    byte[] publicKey = key.publicKey(false);

    // The older recovery API operates on the public digest/signature only,
    // never on the private scalar or nonce.
    int recId = -1;
    for (int i = 0; i < 4; i++) {
      ECKey recovered = ECKey.recoverFromSignature(i, signature, digest, false);
      if (recovered != null && Arrays.equals(recovered.getPubKeyPoint().getEncoded(false), publicKey)) {
        recId = i;
        break;
      }
    }
    if (recId < 0) {
      throw new TokenException("Could not construct a recoverable EOS K1 signature");
    }

    byte[] compact = new byte[65];
    compact[0] = (byte) (31 + recId);
    System.arraycopy(NumericUtil.bigIntegerToBytesWithZeroPadded(signature.r, 32), 0, compact, 1, 32);
    System.arraycopy(NumericUtil.bigIntegerToBytesWithZeroPadded(signature.s, 32), 0, compact, 33, 32);
    return serialEOSSignature(compact);
  }

  private static String serialEOSSignature(byte[] data) {
    byte[] toHash = ByteUtil.concat(data, "K1".getBytes(StandardCharsets.US_ASCII));
    RIPEMD160Digest digest = new RIPEMD160Digest();
    digest.update(toHash, 0, toHash.length);
    byte[] out = new byte[20];
    digest.doFinal(out, 0);
    return "SIG_K1_" + Base58.encode(ByteUtil.concat(data, Arrays.copyOf(out, 4)));
  }
}
