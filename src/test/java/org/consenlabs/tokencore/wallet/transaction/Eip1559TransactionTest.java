package org.consenlabs.tokencore.wallet.transaction;

import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.junit.jupiter.api.Test;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class Eip1559TransactionTest {
  // Public synthetic vector key (scalar 2); never use it to hold funds.
  private static final byte[] TEST_KEY = NumericUtil.hexToBytes(
      "0000000000000000000000000000000000000000000000000000000000000002");

  @Test
  void signsLegacyEntryPointAndMatchesEthersReference() {
    Eip1559Transaction tx = transaction(
        BigInteger.ONE, BigInteger.valueOf(2_000_000_000), BigInteger.valueOf(100_000_000_000L),
        "0x3535353535353535353535353535353535353535", "");
    // Offline ethers 6.16.0 Wallet.signTransaction; no provider, synthetic test vector.
    String raw = "02f8730180847735940085174876e800825208943535353535353535353535353535353535353535"
        + "880de0b6b3a764000080c001a086b70ba70e305ba32813391ca852a987f388c55356d0328807c3355a20e3d6aa"
        + "a0431df4714020c105dea60b1bb43c172f8eaa627b52da166c83b83e754c7724dd";
    TxSignResult result = tx.sign(BigInteger.ONE, TEST_KEY);
    assertEquals(raw, tx.sign(1, TEST_KEY));
    assertEquals(raw, result.getSignedTx());
    assertEquals("0xac09d2469a7d6d7ca3e5d7e0838decb88b803338f0aed2fc969c3c4c9d136f3c", result.getTxHash());
    assertThrows(IllegalArgumentException.class, () -> tx.sign(2, TEST_KEY));
    assertThrows(IllegalArgumentException.class, () -> tx.signTransaction("2", "", null));
  }

  @Test
  void supportsLargeChainIdAndNonemptyAccessListAndKeepsInputImmutable() {
    BigInteger chainId = new BigInteger("4294967297");
    List<String> keys = new ArrayList<>(Arrays.asList(
        "0x0000000000000000000000000000000000000000000000000000000000000001",
        "0x0202020202020202020202020202020202020202020202020202020202020202"));
    List<Eip1559Transaction.AccessListEntry> entries = new ArrayList<>(Collections.singletonList(
        new Eip1559Transaction.AccessListEntry("0x1212121212121212121212121212121212121212", keys)));
    Eip1559Transaction tx = new Eip1559Transaction(
        chainId, BigInteger.valueOf(7), BigInteger.valueOf(1_000_000_000), BigInteger.valueOf(30_000_000_000L),
        BigInteger.valueOf(51000), "0X5656565656565656565656565656565656565656", BigInteger.ZERO, "0xdeadbeef",
        entries);
    keys.clear();
    entries.clear();
    TxSignResult result = tx.sign(chainId, TEST_KEY);
    assertEquals("02f8d085010000000107843b9aca008506fc23ac0082c738945656565656565656565656565656565656565656"
        + "8084deadbeeff85bf859941212121212121212121212121212121212121212f842a00000000000000000000000000000000000000000000000000000000000000001"
        + "a0020202020202020202020202020202020202020202020202020202020202020201a0cd2a1a1026e03bc21e27c05cebd9b92415f41d0645f7fee70d4ef86ad431ef3a"
        + "a009dbbb2ba5f17458bd392902066f0349f7b3e484df984a104261a1dfe6f2ace6", result.getSignedTx());
    assertEquals("0xe97744f4115d8330d2467e9227345d23d021b71fa7c47516d79b1dafaa506988", result.getTxHash());
  }

  @Test
  void emptyDestinationEncodesContractCreation() {
    BigInteger chainId = BigInteger.valueOf(84532);
    Eip1559Transaction tx = new Eip1559Transaction(
        chainId, BigInteger.ONE, BigInteger.ONE, BigInteger.valueOf(2),
        BigInteger.valueOf(70000), null, BigInteger.ZERO, "0x6000");
    assertEquals("0xb8ec3e9dac30209a18baf42d80f442a80a98317dbee20806db5081a11eb4bd8c",
        tx.sign(chainId, TEST_KEY).getTxHash());
  }

  @Test
  void rejectsMalformedQuantitiesAndByteFieldsBeforeSigning() {
    assertThrows(IllegalArgumentException.class,
        () -> transaction(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, null, ""));
    assertThrows(IllegalArgumentException.class,
        () -> transaction(BigInteger.ONE, BigInteger.valueOf(-1), BigInteger.ONE, null, ""));
    assertThrows(IllegalArgumentException.class,
        () -> transaction(BigInteger.ONE, BigInteger.TEN, BigInteger.ONE, null, ""));
    assertThrows(IllegalArgumentException.class,
        () -> transaction(BigInteger.ONE, BigInteger.ONE, BigInteger.ONE, "0x12", ""));
    assertThrows(IllegalArgumentException.class,
        () -> transaction(BigInteger.ONE, BigInteger.ONE, BigInteger.ONE, null, "0xabc"));
    assertThrows(IllegalArgumentException.class,
        () -> transaction(BigInteger.ONE, BigInteger.ONE, BigInteger.ONE, null, "0x0x00"));
    assertThrows(IllegalArgumentException.class,
        () -> new Eip1559Transaction.AccessListEntry(
            "0x1212121212121212121212121212121212121212", Collections.singletonList("0x01")));
  }

  private static Eip1559Transaction transaction(
      BigInteger chainId, BigInteger tip, BigInteger fee, String to, String data) {
    return new Eip1559Transaction(chainId, BigInteger.ZERO, tip, fee, BigInteger.valueOf(21_000), to,
        BigInteger.valueOf(1_000_000_000_000_000_000L), data);
  }
}
