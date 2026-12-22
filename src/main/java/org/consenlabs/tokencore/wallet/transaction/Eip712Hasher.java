package org.consenlabs.tokencore.wallet.transaction;

import com.fasterxml.jackson.databind.JsonNode;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * EIP-712 typed structured data hashing (eth_signTypedData_v4).
 * Intended for already parsed, finite JSON values; caller validates signing intent.
 */
public final class Eip712Hasher {
  private static final String DOMAIN = "EIP712Domain";
  private static final int WORD_BYTES = 32;
  private static final int MAX_DEPTH = 64;
  private static final Pattern IDENTIFIER = Pattern.compile("[A-Za-z_$][A-Za-z0-9_$]*");
  private static final Pattern NUMBER_TYPE = Pattern.compile("u?int[0-9]*");
  private static final Pattern BYTES_TYPE = Pattern.compile("bytes[0-9]*");
  private static final Pattern POSITIVE_DECIMAL = Pattern.compile("[1-9][0-9]*");
  private static final Pattern DECIMAL = Pattern.compile("0|-?[1-9][0-9]*");
  private static final Pattern HEX = Pattern.compile("[0-9a-fA-F]*");

  private Eip712Hasher() {
  }

  public static byte[] hashTypedDataV4(JsonNode root) {
    requireObject(root, "typed data");
    Map<String, List<Field>> types = parseTypes(root.get("types"));
    String primary = requireText(root.get("primaryType"), "primaryType");
    if (!types.containsKey(primary) || !types.containsKey(DOMAIN)) {
      throw new IllegalArgumentException("Missing declaration for primaryType or EIP712Domain");
    }
    Map<String, byte[]> typeHashes = new HashMap<>();
    KeccakDigest digest = new KeccakDigest(256);
    digest.update((byte) 0x19);
    digest.update((byte) 0x01);
    update(digest, hashStruct(types, typeHashes, DOMAIN, root.get("domain"), 0));
    update(digest, hashStruct(types, typeHashes, primary, root.get("message"), 0));
    return finish(digest);
  }

  private static Map<String, List<Field>> parseTypes(JsonNode declarations) {
    requireObject(declarations, "types");
    Map<String, List<Field>> types = new LinkedHashMap<>();
    Iterator<String> names = declarations.fieldNames();
    while (names.hasNext()) {
      String name = names.next();
      if (!IDENTIFIER.matcher(name).matches() || isAtomicName(name)) {
        throw new IllegalArgumentException("Invalid struct type name");
      }
      types.put(name, new ArrayList<>());
    }
    for (Map.Entry<String, List<Field>> definition : types.entrySet()) {
      JsonNode fields = declarations.get(definition.getKey());
      if (!fields.isArray()) {
        throw new IllegalArgumentException("Expected array of struct field declarations");
      }
      Set<String> usedNames = new HashSet<>();
      for (JsonNode field : fields) {
        requireObject(field, "field declaration");
        String name = requireText(field.get("name"), "field name");
        String type = requireText(field.get("type"), "field type");
        if (!IDENTIFIER.matcher(name).matches() || !usedNames.add(name)) {
          throw new IllegalArgumentException("Invalid or duplicate struct field name");
        }
        definition.getValue().add(new Field(name, type, parseType(types, type)));
      }
    }
    return types;
  }

  private static boolean isAtomicName(String name) {
    return "string".equals(name) || "bool".equals(name) || "address".equals(name)
        || NUMBER_TYPE.matcher(name).matches() || BYTES_TYPE.matcher(name).matches();
  }

  private static ValueType parseType(Map<String, List<Field>> types, String declared) {
    int suffix = declared.indexOf('[');
    String base = suffix < 0 ? declared : declared.substring(0, suffix);
    ValueType type;
    if (types.containsKey(base)) {
      type = new ValueType(Kind.STRUCT, 0, base, null);
    } else if ("string".equals(base)) {
      type = new ValueType(Kind.STRING, 0, null, null);
    } else if ("bool".equals(base)) {
      type = new ValueType(Kind.BOOL, 0, null, null);
    } else if ("address".equals(base)) {
      type = new ValueType(Kind.ADDRESS, 20, null, null);
    } else if ("bytes".equals(base)) {
      type = new ValueType(Kind.BYTES, 0, null, null);
    } else if (BYTES_TYPE.matcher(base).matches()) {
      int size = parsePositive(base.substring(5), 2, "fixed bytes width");
      if (size > WORD_BYTES) {
        throw new IllegalArgumentException("Fixed bytes width must be 1 through 32");
      }
      type = new ValueType(Kind.FIXED_BYTES, size, null, null);
    } else if (NUMBER_TYPE.matcher(base).matches()) {
      boolean unsigned = base.startsWith("uint");
      int bits = parsePositive(base.substring(unsigned ? 4 : 3), 3, "integer width");
      if (bits > 256 || bits % 8 != 0) {
        throw new IllegalArgumentException("Integer width must be a multiple of 8 from 8 to 256");
      }
      type = new ValueType(unsigned ? Kind.UINT : Kind.INT, bits, null, null);
    } else {
      throw new IllegalArgumentException("Unsupported EIP-712 field type");
    }
    int dimensions = 0;
    while (suffix >= 0) {
      if (declared.charAt(suffix) != '[' || ++dimensions > MAX_DEPTH) {
        throw new IllegalArgumentException("Invalid EIP-712 array declaration");
      }
      int end = declared.indexOf(']', suffix + 1);
      if (end < 0) {
        throw new IllegalArgumentException("Unclosed EIP-712 array dimension");
      }
      String count = declared.substring(suffix + 1, end);
      int size = count.isEmpty() ? -1 : parsePositive(count, 10, "fixed array length");
      type = new ValueType(Kind.ARRAY, size, type.struct, type);
      suffix = end + 1 == declared.length() ? -1 : end + 1;
    }
    return type;
  }

  private static int parsePositive(String text, int limit, String label) {
    if (text.length() > limit || !POSITIVE_DECIMAL.matcher(text).matches()) {
      throw new IllegalArgumentException("Invalid " + label);
    }
    try {
      return Integer.parseInt(text);
    } catch (NumberFormatException ex) {
      throw new IllegalArgumentException("Out of range " + label, ex);
    }
  }

  private static byte[] typeHash(Map<String, List<Field>> types, String primary) {
    Set<String> deps = new TreeSet<>();
    Deque<String> pending = new ArrayDeque<>();
    pending.push(primary);
    while (!pending.isEmpty()) {
      String name = pending.pop();
      if (deps.add(name)) {
        for (Field field : types.get(name)) {
          if (field.type.struct != null) {
            pending.push(field.type.struct);
          }
        }
      }
    }
    deps.remove(primary);
    StringBuilder encoding = new StringBuilder();
    appendDefinition(encoding, types, primary);
    for (String name : deps) {
      appendDefinition(encoding, types, name);
    }
    return hashBytes(encoding.toString().getBytes(StandardCharsets.UTF_8));
  }

  private static void appendDefinition(StringBuilder dest, Map<String, List<Field>> types, String name) {
    dest.append(name).append('(');
    String separator = "";
    for (Field f : types.get(name)) {
      dest.append(separator).append(f.declared).append(' ').append(f.name);
      separator = ",";
    }
    dest.append(')');
  }

  private static byte[] hashStruct(Map<String, List<Field>> types, Map<String, byte[]> typeHashes,
                                   String name, JsonNode value, int depth) {
    checkDepth(depth);
    requireObject(value, "struct " + name);
    List<Field> fields = types.get(name);
    if (value.size() != fields.size()) {
      throw new IllegalArgumentException("Missing or undeclared field in " + name);
    }
    KeccakDigest digest = new KeccakDigest(256);
    update(digest, typeHashes.computeIfAbsent(name, key -> typeHash(types, key)));
    for (Field f : fields) {
      JsonNode field = value.get(f.name);
      if (field == null || field.isNull() || field.isMissingNode()) {
        throw new IllegalArgumentException("Missing or null field in " + name + ": " + f.name);
      }
      update(digest, encodeField(types, typeHashes, f.type, field, depth + 1));
    }
    return finish(digest);
  }

  private static byte[] encodeField(Map<String, List<Field>> types, Map<String, byte[]> typeHashes,
                                    ValueType type, JsonNode value, int depth) {
    checkDepth(depth);
    switch (type.kind) {
      case ARRAY:
        if (!value.isArray() || (type.width >= 0 && value.size() != type.width)) {
          throw new IllegalArgumentException("Wrong type or length for EIP-712 array");
        }
        KeccakDigest array = new KeccakDigest(256);
        for (JsonNode element : value) {
          update(array, encodeField(types, typeHashes, type.element, element, depth + 1));
        }
        return finish(array);
      case STRUCT:
        return hashStruct(types, typeHashes, type.struct, value, depth);
      case STRING:
        String text = requireText(value, "string");
        if (!StandardCharsets.UTF_8.newEncoder().canEncode(text)) {
          throw new IllegalArgumentException("Invalid Unicode in EIP-712 string");
        }
        return hashBytes(text.getBytes(StandardCharsets.UTF_8));
      case BOOL:
        if (!value.isBoolean()) {
          throw new IllegalArgumentException("Expected EIP-712 boolean");
        }
        byte[] word = new byte[WORD_BYTES];
        word[WORD_BYTES - 1] = value.booleanValue() ? (byte) 1 : 0;
        return word;
      case ADDRESS:
      case FIXED_BYTES:
        byte[] raw = readHex(value);
        if (raw.length != type.width) {
          throw new IllegalArgumentException("Wrong byte length for EIP-712 value");
        }
        if (type.kind == Kind.FIXED_BYTES) {
          return Arrays.copyOf(raw, WORD_BYTES);
        }
        byte[] address = new byte[WORD_BYTES];
        System.arraycopy(raw, 0, address, WORD_BYTES - raw.length, raw.length);
        return address;
      case BYTES:
        return hashBytes(readHex(value));
      case INT:
      case UINT:
        return integerWord(value, type.width, type.kind == Kind.UINT);
      default:
        throw new IllegalStateException("Unsupported EIP-712 value kind");
    }
  }

  private static byte[] integerWord(JsonNode value, int bits, boolean unsigned) {
    BigInteger number;
    if (value.isIntegralNumber()) {
      number = value.bigIntegerValue();
    } else if (value.isTextual()) {
      String text = value.textValue();
      if (text.length() >= 3 && text.length() <= 66 && text.startsWith("0x")
          && HEX.matcher(text.substring(2)).matches()) {
        number = new BigInteger(text.substring(2), 16);
      } else if (text.length() <= 79 && DECIMAL.matcher(text).matches()) {
        number = new BigInteger(text);
      } else {
        throw new IllegalArgumentException("Expected an exact EIP-712 integer");
      }
    } else {
      throw new IllegalArgumentException("Expected an exact EIP-712 integer");
    }
    // BigInteger.bitLength excludes a two's-complement sign bit (also for negatives).
    if ((unsigned && number.signum() < 0) || number.bitLength() > (unsigned ? bits : bits - 1)) {
      throw new IllegalArgumentException("Integer outside declared EIP-712 width");
    }
    byte[] word = new byte[WORD_BYTES];
    byte[] raw = number.toByteArray();
    int offset = raw.length == WORD_BYTES + 1 ? 1 : 0; // leading unsigned sign byte only
    if (number.signum() < 0) {
      Arrays.fill(word, (byte) 0xff);
    }
    System.arraycopy(raw, offset, word, WORD_BYTES - (raw.length - offset), raw.length - offset);
    return word;
  }

  private static byte[] readHex(JsonNode value) {
    String hex = requireText(value, "hexadecimal byte string");
    String digits = hex.startsWith("0x") || hex.startsWith("0X") ? hex.substring(2) : hex;
    if ((digits.length() & 1) != 0 || !HEX.matcher(digits).matches()) {
      throw new IllegalArgumentException("Expected a whole-byte hexadecimal EIP-712 value");
    }
    return NumericUtil.hexToBytes(digits);
  }

  private static void checkDepth(int depth) {
    if (depth > MAX_DEPTH) {
      throw new IllegalArgumentException("EIP-712 value nesting exceeds 64 levels");
    }
  }

  private static String requireText(JsonNode node, String description) {
    if (node == null || !node.isTextual()) {
      throw new IllegalArgumentException("Expected JSON string for EIP-712 " + description);
    }
    return node.textValue();
  }

  private static void requireObject(JsonNode node, String description) {
    if (node == null || !node.isObject()) {
      throw new IllegalArgumentException("Expected JSON object for EIP-712 " + description);
    }
  }

  private static byte[] hashBytes(byte[] bytes) {
    KeccakDigest digest = new KeccakDigest(256);
    update(digest, bytes);
    return finish(digest);
  }

  private static void update(KeccakDigest digest, byte[] data) {
    digest.update(data, 0, data.length);
  }

  private static byte[] finish(KeccakDigest digest) {
    byte[] word = new byte[WORD_BYTES];
    digest.doFinal(word, 0);
    return word;
  }

  private enum Kind {
    ARRAY, STRUCT, STRING, BOOL, ADDRESS, BYTES, FIXED_BYTES, INT, UINT
  }

  private static final class ValueType {
    final Kind kind;
    final int width;
    final String struct;
    final ValueType element;

    ValueType(Kind kind, int width, String struct, ValueType element) {
      this.kind = kind;
      this.width = width;
      this.struct = struct;
      this.element = element;
    }
  }

  private static final class Field {
    final String name;
    final String declared;
    final ValueType type;

    Field(String name, String declared, ValueType type) {
      this.name = name;
      this.declared = declared;
      this.type = type;
    }
  }
}
