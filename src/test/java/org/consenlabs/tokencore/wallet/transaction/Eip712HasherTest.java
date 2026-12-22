package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.math.BigInteger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class Eip712HasherTest {
  private static final ObjectMapper MAPPER = new ObjectMapper().enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);

  @Test
  void matchesExternalEthersDigestAndSignatureFixtures() throws Exception {
    try (InputStream stream = getClass().getResourceAsStream("/eip712/ethers-v6-vectors.json")) {
      assertNotNull(stream);
      JsonNode vectors = MAPPER.readTree(stream).get("vectors");
      assertEquals(7, vectors.size());
      for (JsonNode vector : vectors) {
        String label = vector.get("label").asText();
        JsonNode root = MAPPER.readTree(vector.get("wire").asText());
        assertEquals(vector.get("digest").asText(), "0x" + digest(root), label);
        assertEquals(vector.get("signature").asText(),
            "0x" + TypedDataSigner.signTypedDataV4Hex(root, Eip712InteropDriver.key()), label);
      }
    }
  }

  @Test
  void preservesFullWidthForJacksonNumbersAndExactDecimalStrings() throws Exception {
    BigInteger big = BigInteger.ONE.shiftLeft(190).add(BigInteger.valueOf(7));
    JsonNode asNumber = single("uint256", big.toString());
    JsonNode asText = single("uint256", "\"" + big + "\"");
    assertEquals(big, asNumber.path("message").path("value").bigIntegerValue());
    assertArrayEquals(Eip712Hasher.hashTypedDataV4(asNumber), Eip712Hasher.hashTypedDataV4(asText));
    assertNotEquals(digest(single("uint256", "7")), digest(asNumber));
    assertNotEquals(digest(single("uint256", big.add(BigInteger.ONE).toString())), digest(asNumber));
    assertEquals(digest(single("uint256", "255")), digest(single("uint256", "\"0x00ff\"")));
  }

  @Test
  void checksEverySolidityIntegerWidthAndSign() throws Exception {
    for (int bits = 8; bits <= 256; bits += 8) {
      int width = bits;
      BigInteger unsignedLimit = BigInteger.ONE.shiftLeft(width);
      BigInteger signedLimit = BigInteger.ONE.shiftLeft(bits - 1);
      assertDoesNotThrow(() -> digest(single("uint" + width, unsignedLimit.subtract(BigInteger.ONE).toString())));
      assertDoesNotThrow(() -> digest(single("int" + width, signedLimit.negate().toString())));
      assertDoesNotThrow(() -> digest(single("int" + width, signedLimit.subtract(BigInteger.ONE).toString())));
      reject("uint" + bits, unsignedLimit.toString());
      reject("uint" + bits, "-1");
      reject("int" + bits, signedLimit.toString());
      reject("int" + bits, signedLimit.negate().subtract(BigInteger.ONE).toString());
    }
  }

  @Test
  void refusesImplicitOrFractionalIntegerConversions() throws Exception {
    for (String value : new String[]{"null","true","{}","[]","1.0","1e3","\"1.0\"","\"1e3\"",
        "\"+1\"","\"01\"","\"-0\"","\" 1\"","\"１\"","\"\"","\"0x\"","\"0xffz\"","\"-0xff\""}) {
      reject("uint256", value);
    }
    assertThrows(IllegalArgumentException.class, () -> TypedDataSigner.signTypedDataV4(single("uint8","256"), null));
  }

  @Test
  void rejectsInvalidWidthsArraysAndElementTypes() throws Exception {
    for (String type : new String[]{"uint","int","uint0","int7","uint257","int264","uint08",
        "uint256 ","uint256[0]","uint256[01]","uint256[2]x","uint256[","uint256[][", "uint256[2147483648]",
        "bytes0","bytes33","bytes01","Unlisted"}) {
      reject(type, "1");
    }
    reject("uint8[2]", "[1]");
    reject("uint8[2]", "[1,2,3]");
    reject("uint8[2][]", "[[1,2],[3]]");
    reject("uint8[2][]", "[[1,2],[3,256]]");
    reject("int8[][2]", "[[-129],[]]");
    reject("int8[]", "[null]");
    reject("bytes2[]", "[\"0x0001\",\"0x11\"]");
    assertDoesNotThrow(() -> digest(single("int8[][2]", "[[-128,127],[]]")));
  }

  @Test
  void requiresRealJsonTypesAndExactByteLengths() throws Exception {
    reject("string", "3");
    reject("bool", "\"false\"");
    reject("bool", "0");
    reject("bytes", "\"hello\"");
    reject("bytes", "\"0x1\"");
    reject("bytes", "{}");
    reject("bytes1", "\"0x0011\"");
    reject("bytes2", "\"0x11\"");
    reject("address", "\"0x1234\"");
    reject("address", "\"0x11111111111111111111111111111111111111xz\"");
    assertDoesNotThrow(() -> digest(single("bytes", "\"0x\"")));
    assertDoesNotThrow(() -> digest(single("address", "\"1111111111111111111111111111111111111111\"")));
  }

  @Test
  void requiresDeclaredObjectFieldsAndUniqueSchemaNames() throws Exception {
    ObjectNode root = (ObjectNode) single("uint8", "42");
    ObjectNode message = (ObjectNode) root.get("message");
    message.put("other", "undeclared");
    assertThrows(IllegalArgumentException.class, () -> digest(root));
    message.remove("other");
    message.remove("value");
    message.put("other", 42);
    assertThrows(IllegalArgumentException.class, () -> digest(root));
    ObjectNode extraDomain = (ObjectNode) single("uint8", "42");
    ((ObjectNode) extraDomain.get("domain")).put("hidden", true);
    assertThrows(IllegalArgumentException.class, () -> digest(extraDomain));
    ObjectNode duplicate = (ObjectNode) single("uint8", "42");
    ((com.fasterxml.jackson.databind.node.ArrayNode) duplicate.path("types").path("X"))
        .add(duplicate.path("types").path("X").get(0));
    assertThrows(IllegalArgumentException.class, () -> digest(duplicate));
    assertThrows(IllegalArgumentException.class, () -> digest(null));
    assertThrows(IllegalArgumentException.class, () -> digest(MAPPER.readTree("{\"types\":[]}")));
  }

  @Test
  void handlesFiniteRecursiveDeclarationsAndCapsValueDepth() throws Exception {
    ObjectNode root = (ObjectNode) MAPPER.readTree("{\"types\":{\"EIP712Domain\":[],\"Tree\":["
        + "{\"name\":\"children\",\"type\":\"Tree[]\"}]},\"primaryType\":\"Tree\","
        + "\"domain\":{},\"message\":{\"children\":[]}}");
    assertDoesNotThrow(() -> digest(root));
    ObjectNode node = (ObjectNode) root.get("message");
    for (int i = 0; i < 65; i++) {
      node = node.putArray("children").addObject();
    }
    node.putArray("children");
    assertThrows(IllegalArgumentException.class, () -> digest(root));
  }

  private static JsonNode single(String type, String value) throws Exception {
    return MAPPER.readTree("{\"types\":{\"EIP712Domain\":[],\"X\":[{\"name\":\"value\",\"type\":\""
      + type + "\"}]},\"primaryType\":\"X\",\"domain\":{},\"message\":{\"value\":" + value + "}}");
  }

  private static void reject(String type, String value) throws Exception {
    JsonNode root = single(type, value);
    assertThrows(IllegalArgumentException.class, () -> digest(root), type + " / " + value);
  }

  private static String digest(JsonNode root) {
    return NumericUtil.bytesToHex(Eip712Hasher.hashTypedDataV4(root));
  }
}
