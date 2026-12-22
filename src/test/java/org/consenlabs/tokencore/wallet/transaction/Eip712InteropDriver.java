package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.io.IOException;
import java.util.Arrays;

/** Test-only driver using the real packed JAR and public EIP-155 fixture key. */
public final class Eip712InteropDriver {
  private Eip712InteropDriver() {
  }

  public static void main(String[] args) throws IOException {
    if (!Eip712Hasher.class.getProtectionDomain().getCodeSource().getLocation().getPath().endsWith(".jar")) {
      throw new IllegalStateException("Interop must exercise the packaged SDK JAR");
    }
    ObjectMapper mapper = new ObjectMapper().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);
    JsonNode input = mapper.readTree(System.in);
    byte[] key = key();
    try {
      System.out.println(mapper.createObjectNode()
          .put("digest", "0x" + NumericUtil.bytesToHex(Eip712Hasher.hashTypedDataV4(input)))
          .put("signature", "0x" + TypedDataSigner.signTypedDataV4Hex(input, key)));
    } finally {
      Arrays.fill(key, (byte) 0);
    }
  }

  static byte[] key() {
    return NumericUtil.hexToBytes("4646464646464646464646464646464646464646464646464646464646464646");
  }
}
