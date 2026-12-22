package org.consenlabs.tokencore.foundation.crypto;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;

class Web3KdfVectorsTest {
  @Test
  void matchesRfc7914Section11Pbkdf2OutputAtDeclared64Bytes() {
    PBKDF2Crypto crypto = PBKDF2Crypto.createPBKDF2Crypto();
    crypto.getKdfparams().setSalt("73616c74");
    crypto.getKdfparams().setDklen(64);
    crypto.getKdfparams().setC(1);
    assertEquals("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
            + "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
        NumericUtil.bytesToHex(crypto.generateDerivedKey("passwd".getBytes(StandardCharsets.US_ASCII))));
  }

  @Test
  void matchesRfc7914Section12ScryptOutputAtDeclared64Bytes() {
    SCryptCrypto crypto = SCryptCrypto.createSCryptCrypto();
    crypto.getKdfparams().setSalt("4e61436c");
    crypto.getKdfparams().setDklen(64);
    crypto.getKdfparams().setN(1024);
    crypto.getKdfparams().setR(8);
    crypto.getKdfparams().setP(16);
    assertEquals("fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"
            + "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640",
        NumericUtil.bytesToHex(crypto.generateDerivedKey("password".getBytes(StandardCharsets.US_ASCII))));
  }
}
