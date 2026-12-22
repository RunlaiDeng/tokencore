package org.consenlabs.tokencore.wallet;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.consenlabs.tokencore.foundation.crypto.PBKDF2Params;
import org.consenlabs.tokencore.foundation.crypto.SCryptParams;
import org.consenlabs.tokencore.wallet.keystore.V3Keystore;
import org.consenlabs.tokencore.wallet.model.*;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.InputStream;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.*;

class Web3V3KeystoreTest {
  static final String ADDRESS = "008aeeda4d805471df9b2a5b0f38a0c3bcba786b";
  static final String PASSWORD = "testpassword";
  private static final ObjectMapper MAPPER = new ObjectMapper();

  @TempDir
  Path temporary;
  private KeystoreStorage previousStorage;
  private Identity previousIdentity;

  @BeforeEach
  void setup() {
    previousStorage = WalletManager.storage;
    previousIdentity = Identity.currentIdentity;
    WalletManager.storage = () -> temporary.toFile();
    WalletManager.clearKeystoreMap();
    Identity.currentIdentity = null;
    Identity.createIdentity("fixture only", "local fixture password", "", Network.MAINNET, Metadata.NONE);
  }

  @AfterEach
  void tearDown() {
    WalletManager.clearKeystoreMap();
    WalletManager.storage = previousStorage;
    Identity.currentIdentity = previousIdentity;
  }

  @Test
  void importsPublishedPbkdf2VectorWithoutOptionalAddressAndLooksItUp() throws Exception {
    ObjectNode fixture = vector("pbkdf2");
    assertFalse(fixture.has("address"));
    Wallet wallet = WalletManager.importWalletFromKeystore(metadata(), fixture.toString(), PASSWORD, false);
    assertEquals(ADDRESS, wallet.getAddress());
    assertEquals(wallet.getId(), WalletManager.findWalletByKeystore(ChainType.ETHEREUM, fixture.toString(), PASSWORD).getId());
    String exported = WalletManager.exportKeystore(wallet.getId(), PASSWORD);
    assertEquals(3, MAPPER.readTree(exported).path("version").intValue());
    assertEquals(ADDRESS, MAPPER.readTree(exported).path("address").asText());
    assertError(Messages.WALLET_INVALID_PASSWORD, () -> WalletManager.exportKeystore(wallet.getId(), "wrong password"));
  }

  @Test
  void importsPublishedHistoricalScryptVectorWithoutOptionalAddress() throws Exception {
    ObjectNode fixture = vector("scrypt");
    assertFalse(fixture.has("address"));
    Wallet wallet = WalletManager.importWalletFromKeystore(metadata(), fixture.toString(), PASSWORD, false);
    assertEquals(ADDRESS, wallet.getAddress());
  }

  @Test
  void importsModernScryptAtTheStandardGethResourceBoundary() throws Exception {
    ObjectNode fixture = vector("ethers-standard-scrypt");
    Wallet wallet = WalletManager.importWalletFromKeystore(metadata(), fixture.toString(), "测试🛰️-2026", false);
    assertEquals(fixture.get("address").asText(), wallet.getAddress());
  }

  @Test
  void rejectsWrongPasswordAndMismatchedOptionalAddressWithoutWriting() throws Exception {
    ObjectNode fixture = vector("pbkdf2");
    int before = WalletManager.getKeyMap().size();
    assertError(Messages.MAC_UNMATCH,
        () -> WalletManager.importWalletFromKeystore(metadata(), fixture.toString(), "wrong password", false));
    fixture.put("address", "0x1111111111111111111111111111111111111111");
    assertError(Messages.PRIVATE_KEY_ADDRESS_NOT_MATCH, () -> lookup(fixture));
    assertEquals(before, WalletManager.getKeyMap().size());
    fixture.put("address", "0X" + ADDRESS.toUpperCase(java.util.Locale.ROOT));
    assertNull(lookup(fixture)); // correct address for fixture; not yet stored.
  }

  @Test
  void refusesMalformedHeadersAndCryptoFieldsBeforeDerivation() throws Exception {
    ObjectNode fixture = vector("pbkdf2");
    ObjectNode invalid = fixture.deepCopy();
    invalid.put("version", 4);
    assertError(Messages.WALLET_INVALID_KEYSTORE, () -> lookup(invalid));
    ObjectNode noMac = fixture.deepCopy();
    ((ObjectNode) noMac.path("crypto")).remove("mac");
    V3Keystore direct = MAPPER.treeToValue(noMac, V3Keystore.class);
    assertFalse(direct.verifyPassword(PASSWORD));
    assertError(Messages.WALLET_INVALID, () -> direct.decryptCiphertext(PASSWORD));
    ObjectNode iv = fixture.deepCopy();
    ((ObjectNode) iv.path("crypto").path("cipherparams")).put("iv", "00");
    assertError(Messages.CIPHER_FAIL, () -> lookup(iv));
    ObjectNode data = fixture.deepCopy();
    ((ObjectNode) data.path("crypto")).put("ciphertext", "aa0");
    assertError(Messages.WALLET_INVALID, () -> lookup(data));
    assertError(Messages.WALLET_INVALID_KEYSTORE,
        () -> WalletManager.findWalletByKeystore(ChainType.ETHEREUM, fixture.toString() + " {}", PASSWORD));
    String duplicate = fixture.toString().replace("\"version\":3", "\"version\":3,\"version\":3");
    assertError(Messages.WALLET_INVALID_KEYSTORE,
        () -> WalletManager.findWalletByKeystore(ChainType.ETHEREUM, duplicate, PASSWORD));
  }

  @Test
  void enforcesKeystoreKdfBudgetsAndWholeByteSaltWithoutRunningExpensiveFixtures() throws Exception {
    ObjectNode badC = vector("pbkdf2");
    ((ObjectNode) badC.path("crypto").path("kdfparams")).put("c", 2_000_001);
    assertError(Messages.KDF_PARAMS_INVALID, () -> lookup(badC));
    ObjectNode nonIntegralC = vector("pbkdf2");
    ((ObjectNode) nonIntegralC.path("crypto").path("kdfparams")).put("c", 3.5);
    assertError(Messages.WALLET_INVALID_KEYSTORE, () -> lookup(nonIntegralC));

    PBKDF2Params pb = PBKDF2Params.createPBKDF2Params();
    pb.setSalt("01");
    pb.setDklen(64);
    pb.setC(1_000_000);
    assertDoesNotThrow(pb::validate);
    pb.setC(1_000_001);
    assertError(Messages.KDF_PARAMS_INVALID, pb::validate);
    pb.setC(1);
    pb.setSalt("a");
    assertError(Messages.KDF_PARAMS_INVALID, pb::validate);
    pb.setSalt("01");
    pb.setDklen(31);
    assertError(Messages.KDF_PARAMS_INVALID, pb::validate);

    SCryptParams sc = SCryptParams.createSCryptParams();
    sc.setSalt("01");
    sc.setN(262_144);
    assertDoesNotThrow(sc::validate);
    sc.setR(9);
    assertError(Messages.KDF_PARAMS_INVALID, sc::validate);
    sc.setR(8);
    sc.setP(3);
    assertError(Messages.KDF_PARAMS_INVALID, sc::validate);
    sc.setP(1);
    sc.setN(16385);
    assertError(Messages.KDF_PARAMS_INVALID, sc::validate);
  }

  @Test
  void cacheDoesNotSkipMacValidationAndClearDoesNotBreakKeystore() throws Exception {
    V3Keystore key = V3Keystore.create(metadata(), PASSWORD,
        "4646464646464646464646464646464646464646464646464646464646464646");
    key.getCrypto().cacheDerivedKey(PASSWORD);
    assertTrue(key.verifyPassword(PASSWORD));
    String mac = key.getCrypto().getMac();
    key.getCrypto().setMac(null);
    assertFalse(key.verifyPassword(PASSWORD));
    key.getCrypto().setMac(mac);
    key.getCrypto().cacheDerivedKey(PASSWORD);
    key.getCrypto().clearCachedDerivedKey();
    assertTrue(key.verifyPassword(PASSWORD));
  }

  static Metadata metadata() {
    return new Metadata(ChainType.ETHEREUM, Network.MAINNET, "public fixture", "", Metadata.NONE);
  }

  private static ObjectNode vector(String name) throws Exception {
    try (InputStream in = Web3V3KeystoreTest.class.getResourceAsStream("/web3-v3/" + (name.startsWith("ethers-") ? name : "official-" + name) + ".json")) {
      assertNotNull(in);
      return (ObjectNode) MAPPER.readTree(in);
    }
  }

  private static Wallet lookup(ObjectNode root) {
    return WalletManager.findWalletByKeystore(ChainType.ETHEREUM, root.toString(), PASSWORD);
  }

  private static void assertError(String message, org.junit.jupiter.api.function.Executable fn) {
    assertEquals(message, assertThrows(TokenException.class, fn).getMessage());
  }
}
