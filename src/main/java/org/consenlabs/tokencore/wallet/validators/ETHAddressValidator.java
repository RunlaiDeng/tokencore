package org.consenlabs.tokencore.wallet.validators;

import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.TokenException;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Validates a whole Ethereum address; mixed-case hexadecimal uses the ERC-55 checksum. */
public class ETHAddressValidator implements Validator<Void> {
  private static final Pattern ADDRESS = Pattern.compile("(?:0[xX])?([0-9a-fA-F]{40})");
  private final String address;

  public ETHAddressValidator(String address) {
    this.address = address;
  }

  @Override
  public Void validate() {
    if (!isValidAddress(address)) {
      throw new TokenException(Messages.WALLET_INVALID_ADDRESS);
    }
    return null;
  }

  private static boolean isValidAddress(String address) {
    if (address == null) {
      return false;
    }
    Matcher matcher = ADDRESS.matcher(address);
    if (!matcher.matches()) {
      return false;
    }

    // The optional prefix is not part of the address body or of the ERC-55 hash.
    String hex = matcher.group(1);
    String lower = hex.toLowerCase(Locale.ROOT);
    if (hex.equals(lower) || hex.equals(hex.toUpperCase(Locale.ROOT))) {
      return true; // Preserve legacy unchecksummed, uniform-case input.
    }

    String hash = NumericUtil.bytesToHex(Hash.keccak256(lower.getBytes(StandardCharsets.US_ASCII)));
    for (int i = 0; i < hex.length(); i++) {
      char digit = hex.charAt(i);
      if (digit >= '0' && digit <= '9') {
        continue;
      }
      boolean uppercase = digit >= 'A' && digit <= 'F';
      if (uppercase != (Character.digit(hash.charAt(i), 16) >= 8)) {
        return false;
      }
    }
    return true;
  }
}
