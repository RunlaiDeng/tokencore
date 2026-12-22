package org.consenlabs.tokencore.foundation.crypto;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonSubTypes;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import org.consenlabs.tokencore.foundation.utils.CachedDerivedKey;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.TokenException;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

@JsonTypeInfo(
    use = JsonTypeInfo.Id.NAME,
    include = JsonTypeInfo.As.EXISTING_PROPERTY,
    property = "kdf")
@JsonSubTypes({
    @JsonSubTypes.Type(value = SCryptCrypto.class, name = "scrypt"),
    @JsonSubTypes.Type(value = PBKDF2Crypto.class, name = "pbkdf2")
})
public class Crypto<T extends KDFParams> {
  static final String CTR = "aes-128-ctr";
  static final String CBC = "aes-128-cbc";

  static final int IV_LENGTH = 16;
  static final int SALT_LENGTH = 32;

  private String ciphertext;
  private String mac;
  String cipher;
  private CipherParams cipherparams;

  /**
   * !!! This function is used for testcase, and do not call this in other places;
   *
   * @return
   */
  CachedDerivedKey getCachedDerivedKey() {
    return cachedDerivedKey;
  }

  @JsonIgnore
  private volatile CachedDerivedKey cachedDerivedKey;

  private synchronized void setCachedDerivedKey(CachedDerivedKey replacement) {
    CachedDerivedKey previous = this.cachedDerivedKey;
    this.cachedDerivedKey = replacement;
    if (previous != null) {
      previous.clear();
    }
  }

  String kdf;
  T kdfparams;

  public static Crypto createPBKDF2Crypto(String password, byte[] origin) {
    return createCrypto(password, origin, PBKDF2Crypto.PBKDF2, false);
  }


  public static Crypto createPBKDF2CryptoWithKDFCached(String password, byte[] origin) {
    return createCrypto(password, origin, PBKDF2Crypto.PBKDF2, true);
  }


  public static Crypto createSCryptCrypto(String password, byte[] origin) {
    return createCrypto(password, origin, SCryptCrypto.SCRYPT, false);
  }


  private static Crypto createCrypto(String password, byte[] origin, String kdfType, boolean isCached) {
    if (origin == null || origin.length == 0 || origin.length > KeystoreLimits.MAX_CIPHERTEXT_BYTES) {
      throw new TokenException(Messages.WALLET_INVALID);
    }
    Crypto crypto = PBKDF2Crypto.PBKDF2.equals(kdfType) ? PBKDF2Crypto.createPBKDF2Crypto() : SCryptCrypto.createSCryptCrypto();

    crypto.setCipher(CTR);
    byte[] iv = NumericUtil.generateRandomBytes(IV_LENGTH);
    CipherParams cipherparams = new CipherParams();
    cipherparams.setIv(NumericUtil.bytesToHex(iv));
    crypto.setCipherparams(cipherparams);

    byte[] derivedKey = crypto.derive(password, StandardCharsets.UTF_8);
    try {
      byte[] encrypted = crypto.encrypt(derivedKey, iv, origin);
      crypto.ciphertext = NumericUtil.bytesToHex(encrypted);
      crypto.mac = NumericUtil.bytesToHex(Hash.generateMac(derivedKey, encrypted));
      if (isCached) {
        crypto.setCachedDerivedKey(new CachedDerivedKey(password, derivedKey));
      }
      return crypto;
    } finally {
      Arrays.fill(derivedKey, (byte) 0);
    }
  }

  Crypto() {
  }

  public boolean verifyPassword(String password) {
    try {
      byte[] derivedKey = verifiedDerivedKey(password);
      Arrays.fill(derivedKey, (byte) 0);
      return true;
    } catch (RuntimeException ignored) {
      return false;
    }
  }

  public void cacheDerivedKey(String password) {
    byte[] derivedKey = verifiedDerivedKey(password);
    try {
      setCachedDerivedKey(new CachedDerivedKey(password, derivedKey));
    } finally {
      Arrays.fill(derivedKey, (byte) 0);
    }
  }

  public void clearCachedDerivedKey() {
    setCachedDerivedKey(null);
  }

  private byte[] verifiedDerivedKey(String password) {
    validate();
    if (password == null) {
      throw new TokenException(Messages.WALLET_INVALID_PASSWORD);
    }
    byte[] expectedMac = KeystoreLimits.decodeHex(mac);
    byte[] encrypted = KeystoreLimits.decodeHex(ciphertext);
    CachedDerivedKey cache = cachedDerivedKey;
    if (cache != null) {
      byte[] key = cache.getDerivedKey(password);
      if (key != null) {
        if (macMatches(key, expectedMac, encrypted)) {
          return key;
        }
        Arrays.fill(key, (byte) 0);
      }
    }
    byte[] key = derive(password, StandardCharsets.UTF_8);
    if (macMatches(key, expectedMac, encrypted)) {
      return key;
    }
    Arrays.fill(key, (byte) 0);
    // Historical writers used the platform charset. Allow reading such files on
    // those same runtimes while all newly written passwords use explicit UTF-8.
    Charset originalCharset = Charset.defaultCharset();
    if (!StandardCharsets.UTF_8.equals(originalCharset)) {
      byte[] legacy = derive(password, originalCharset);
      if (macMatches(legacy, expectedMac, encrypted)) {
        return legacy;
      }
      Arrays.fill(legacy, (byte) 0);
    }
    throw new TokenException(Messages.WALLET_INVALID_PASSWORD);
  }

  private static boolean macMatches(byte[] key, byte[] expected, byte[] encrypted) {
    return MessageDigest.isEqual(expected, Hash.generateMac(key, encrypted));
  }

  private byte[] derive(String password, Charset charset) {
    if (password == null) {
      throw new TokenException(Messages.WALLET_INVALID_PASSWORD);
    }
    byte[] bytes = password.getBytes(charset);
    try {
      return generateDerivedKey(bytes);
    } finally {
      Arrays.fill(bytes, (byte) 0);
    }
  }

  public void validate() {
    if ((!CTR.equals(cipher) && !CBC.equals(cipher)) || cipherparams == null
        || !KeystoreLimits.validHex(mac, KeystoreLimits.MAC_BYTES, KeystoreLimits.MAC_BYTES)
        || !KeystoreLimits.validHex(ciphertext, 1, KeystoreLimits.MAX_CIPHERTEXT_BYTES)
        || kdfparams == null) {
      throw new TokenException(Messages.WALLET_INVALID);
    }
    cipherparams.validate();
    kdfparams.validate();
    if (CBC.equals(cipher) && KeystoreLimits.decodeHex(ciphertext).length % IV_LENGTH != 0) {
      throw new TokenException(Messages.WALLET_INVALID);
    }
  }

  byte[] generateDerivedKey(byte[] password) {
    throw new UnsupportedOperationException("You invoke the not implement method");
  }

  private byte[] encrypt(byte[] derivedKey, byte[] iv, byte[] text) {

    byte[] encryptKey = Arrays.copyOfRange(derivedKey, 0, IV_LENGTH);

    try {
      return CTR.equals(cipher) ? AES.encryptByCTRNoPadding(text, encryptKey, iv)
          : AES.encryptByCBCNoPadding(text, encryptKey, iv);
    } finally {
      Arrays.fill(encryptKey, (byte) 0);
    }
  }

  public byte[] decrypt(String password) {
    byte[] derivedKey = verifiedDerivedKey(password);
    try {
      return decrypt(derivedKey, KeystoreLimits.decodeHex(cipherparams.getIv()), KeystoreLimits.decodeHex(ciphertext));
    } finally {
      Arrays.fill(derivedKey, (byte) 0);
    }
  }

  private byte[] decrypt(byte[] derivedKey, byte[] iv, byte[] text) {
    byte[] encryptKey = Arrays.copyOfRange(derivedKey, 0, IV_LENGTH);
    try {
      return CTR.equals(cipher) ? AES.decryptByCTRNoPadding(text, encryptKey, iv)
          : AES.decryptByCBCNoPadding(text, encryptKey, iv);
    } finally {
      Arrays.fill(encryptKey, (byte) 0);
    }
  }

  public EncPair deriveEncPair(String password, byte[] origin) {
    byte[] derivedKey = verifiedDerivedKey(password);
    try {
      EncPair pair = new EncPair();
      byte[] iv = NumericUtil.generateRandomBytes(IV_LENGTH);
      pair.setEncStr(NumericUtil.bytesToHex(encrypt(derivedKey, iv, origin)));
      pair.setNonce(NumericUtil.bytesToHex(iv));
      return pair;
    } finally {
      Arrays.fill(derivedKey, (byte) 0);
    }
  }

  public byte[] decryptEncPair(String password, EncPair pair) {
    if (pair == null || !KeystoreLimits.validHex(pair.getNonce(), IV_LENGTH, IV_LENGTH)
        || !KeystoreLimits.validHex(pair.getEncStr(), 0, KeystoreLimits.MAX_CIPHERTEXT_BYTES)) {
      throw new TokenException(Messages.WALLET_INVALID);
    }
    byte[] derivedKey = verifiedDerivedKey(password);
    try {
      return decrypt(derivedKey, KeystoreLimits.decodeHex(pair.getNonce()), KeystoreLimits.decodeHex(pair.getEncStr()));
    } finally {
      Arrays.fill(derivedKey, (byte) 0);
    }
  }

  @JsonProperty(required = true)
  public String getCiphertext() {
    return ciphertext;
  }

  @JsonProperty(required = true)
  public CipherParams getCipherparams() {
    return cipherparams;
  }

  @JsonProperty(required = true)
  public String getMac() {
    return mac;
  }

  @JsonProperty(required = true)
  public String getCipher() {
    return cipher;
  }

  @JsonProperty(required = true)
  public String getKdf() {
    return kdf;
  }

  @JsonProperty(required = true)
  public T getKdfparams() {
    return kdfparams;
  }

  public void setCiphertext(String ciphertext) {
    this.ciphertext = ciphertext;
    clearCachedDerivedKey();
  }

  public void setMac(String mac) {
    this.mac = mac;
    clearCachedDerivedKey();
  }

  public void setCipher(String cipher) {
    this.cipher = cipher;
    clearCachedDerivedKey();
  }

  public void setCipherparams(CipherParams cipherparams) {
    this.cipherparams = cipherparams;
    clearCachedDerivedKey();
  }

  public void setKdf(String kdf) {
    this.kdf = kdf;
    clearCachedDerivedKey();
  }

  public void setKdfparams(T kdfparams) {
    this.kdfparams = kdfparams;
    clearCachedDerivedKey();
  }

  @Override
  public boolean equals(Object o) {
    if (this == o) {
      return true;
    }
    if (!(o instanceof Crypto)) {
      return false;
    }

    Crypto that = (Crypto) o;

    if (cipher != null
        ? !cipher.equals(that.cipher)
        : that.cipher != null) {
      return false;
    }
    if (getCiphertext() != null
        ? !getCiphertext().equals(that.getCiphertext())
        : that.getCiphertext() != null) {
      return false;
    }
    if (getCipherparams() != null
        ? !getCipherparams().equals(that.getCipherparams())
        : that.getCipherparams() != null) {
      return false;
    }
    if (kdf != null
        ? !kdf.equals(that.kdf)
        : that.kdf != null) {
      return false;
    }
    if (this.kdfparams != null
        ? !this.kdfparams.equals(that.kdfparams)
        : that.kdfparams != null) {
      return false;
    }
    return mac != null
        ? mac.equals(that.mac) : that.mac == null;
  }

  @Override
  public int hashCode() {
    int result = cipher != null ? cipher.hashCode() : 0;
    result = 31 * result + (getCiphertext() != null ? getCiphertext().hashCode() : 0);
    result = 31 * result + (getCipherparams() != null ? getCipherparams().hashCode() : 0);
    result = 31 * result + (kdf != null ? kdf.hashCode() : 0);
    result = 31 * result + (this.kdfparams != null ? this.kdfparams.hashCode() : 0);
    result = 31 * result + (mac != null ? mac.hashCode() : 0);
    return result;
  }

}
