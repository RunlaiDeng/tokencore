package org.consenlabs.tokencore.foundation.utils;

import org.consenlabs.tokencore.foundation.crypto.Hash;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

public class CachedDerivedKey {
  private final byte[] hashedPassword;
  private final byte[] derivedKey;
  private boolean cleared;

  public CachedDerivedKey(String password, byte[] derivedKey) {
    this.hashedPassword = hash(password);
    this.derivedKey = derivedKey.clone();
  }

  private static byte[] hash(String password) {
    byte[] bytes = password.getBytes(StandardCharsets.UTF_8);
    byte[] first = Hash.sha256(bytes);
    try {
      return Hash.sha256(first);
    } finally {
      Arrays.fill(bytes, (byte) 0);
      Arrays.fill(first, (byte) 0);
    }
  }

  public synchronized byte[] getDerivedKey(String password) {
    if (cleared || password == null) {
      return null;
    }
    byte[] candidate = hash(password);
    try {
      return MessageDigest.isEqual(hashedPassword, candidate) ? derivedKey.clone() : null;
    } finally {
      Arrays.fill(candidate, (byte) 0);
    }
  }

  public synchronized void clear() {
    Arrays.fill(hashedPassword, (byte) 0);
    Arrays.fill(derivedKey, (byte) 0);
    cleared = true;
  }
}
