package org.consenlabs.tokencore.wallet.validators;

import org.consenlabs.tokencore.wallet.model.Messages;
import org.consenlabs.tokencore.wallet.model.TokenException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class ETHAddressValidatorTest {
  // Public conformance vectors from https://eips.ethereum.org/EIPS/eip-55#test-cases.
  private static final String[] ERC55 = {
      "0x52908400098527886E0F7030069857D2E4169EE7",
      "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
      "0xde709f2102306220921060314715629080e2fb77",
      "0x27b1fdb04752bbc536007a920d24acb045561c26",
      "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
      "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
      "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
      "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"
  };

  @Test
  void acceptsOfficialAddressesWithTheSupportedPrefixSpellings() {
    for (String prefixed : ERC55) {
      String body = prefixed.substring(2);
      assertNull(new ETHAddressValidator(prefixed).validate());
      assertNull(new ETHAddressValidator(body).validate());
      assertNull(new ETHAddressValidator("0X" + body).validate());
    }
  }

  @Test
  void rejectsMalformedAddressStringsWithTheWalletInvalidAddressError() {
    String valid = ERC55[2];
    for (String invalid : new String[] {null, "", valid.substring(1), valid + " ",
        " " + valid, valid + "\n", valid + "\r\n", valid + "0", "0x" + valid,
        valid.substring(0, valid.length() - 1) + "g"}) {
      expectInvalid(invalid);
    }
  }

  @Test
  void checksumIsStillRequiredForMixedCase() {
    String wrongCase = "5aaeb6053F3E94C9b9A09f33669435E7Ef1BeAed";
    expectInvalid("0x" + wrongCase);
    expectInvalid("0X" + wrongCase);
  }

  private static void expectInvalid(String address) {
    TokenException ex = assertThrows(TokenException.class, () -> new ETHAddressValidator(address).validate());
    assertEquals(Messages.WALLET_INVALID_ADDRESS, ex.getMessage());
  }
}
