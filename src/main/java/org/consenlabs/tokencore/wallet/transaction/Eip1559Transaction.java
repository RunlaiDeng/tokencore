package org.consenlabs.tokencore.wallet.transaction;

import org.consenlabs.tokencore.foundation.crypto.Hash;
import org.consenlabs.tokencore.foundation.rlp.RlpEncoder;
import org.consenlabs.tokencore.foundation.rlp.RlpList;
import org.consenlabs.tokencore.foundation.rlp.RlpString;
import org.consenlabs.tokencore.foundation.rlp.RlpType;
import org.consenlabs.tokencore.foundation.utils.ByteUtil;
import org.consenlabs.tokencore.foundation.utils.NumericUtil;
import org.consenlabs.tokencore.wallet.Wallet;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Offline EIP-1559 transaction signing. Amounts and prices are in wei.
 * The returned raw transaction is lowercase hexadecimal without a prefix.
 */
public class Eip1559Transaction implements TransactionSigner {

  private static final int TYPE_2 = 0x02;
  private static final Pattern DECIMAL_CHAIN_ID = Pattern.compile("[1-9][0-9]{0,77}");

  private final BigInteger chainId;
  private final BigInteger nonce;
  private final BigInteger maxPriorityFeePerGas;
  private final BigInteger maxFeePerGas;
  private final BigInteger gasLimit;
  private final byte[] to;
  private final String destinationSpelling;
  private final BigInteger value;
  private final byte[] data;
  private final List<AccessListEntry> accessList;

  public Eip1559Transaction(
      BigInteger chainId,
      BigInteger nonce,
      BigInteger maxPriorityFeePerGas,
      BigInteger maxFeePerGas,
      BigInteger gasLimit,
      String to,
      BigInteger value,
      String data) {
    this(chainId, nonce, maxPriorityFeePerGas, maxFeePerGas, gasLimit, to, value, data,
        Collections.emptyList());
  }

  /** Uses an explicit EIP-2930 access list. Null or empty destination means contract creation. */
  public Eip1559Transaction(
      BigInteger chainId,
      BigInteger nonce,
      BigInteger maxPriorityFeePerGas,
      BigInteger maxFeePerGas,
      BigInteger gasLimit,
      String to,
      BigInteger value,
      String data,
      List<AccessListEntry> accessList) {
    this.chainId = unsigned("chainId", chainId, 256, true);
    this.nonce = unsigned("nonce", nonce, 64, false);
    this.maxPriorityFeePerGas = unsigned("maxPriorityFeePerGas", maxPriorityFeePerGas, 256, false);
    this.maxFeePerGas = unsigned("maxFeePerGas", maxFeePerGas, 256, false);
    if (this.maxPriorityFeePerGas.compareTo(this.maxFeePerGas) > 0) {
      throw new IllegalArgumentException("maxPriorityFeePerGas must not exceed maxFeePerGas");
    }
    this.gasLimit = unsigned("gasLimit", gasLimit, 64, true);
    this.to = to == null || to.isEmpty() ? new byte[0] : decodeHex("to", to, 20);
    // Keep the original case for EIP-55 validation at review time. Existing raw signing
    // constructors accept unchecked hex, including 0X-prefixed and bare addresses.
    this.destinationSpelling = this.to.length == 0 ? "" : "0x" + to.substring(to.length() - 40);
    this.value = unsigned("value", value, 256, false);
    this.data = data == null ? new byte[0] : decodeHex("data", data, -1);
    this.accessList = new ArrayList<>(Objects.requireNonNull(accessList, "accessList"));
    this.accessList.forEach(entry -> Objects.requireNonNull(entry, "accessList entry"));
  }

  @Override
  public TxSignResult signTransaction(String chainID, String password, Wallet wallet) {
    if (chainID == null || !DECIMAL_CHAIN_ID.matcher(chainID).matches()) {
      throw new IllegalArgumentException("Expected a canonical positive decimal Ethereum chain ID");
    }
    requireChainId(new BigInteger(chainID));
    String expectedAddress = WalletSigningIdentity.requireEvmWallet(wallet, chainId);
    byte[] privateKey = wallet.decryptMainKey(password);
    try {
      WalletSigningIdentity.confirmEvmKey(expectedAddress, privateKey);
      return sign(chainId, privateKey);
    } finally {
      if (privateKey != null) Arrays.fill(privateKey, (byte) 0);
    }
  }

  /**
   * Reviews this transaction's actual unsigned fields and includes the type-2 signing
   * hash. The asserted sender is for display only and is not in that hash. Contract
   * creation and nonempty access lists are outside the supported review profile.
   */
  public Map<String, String> review(BigInteger expectedChainId, String from) {
    requireChainId(expectedChainId);
    if (to.length == 0 || !accessList.isEmpty()) {
      throw new IllegalArgumentException("Review requires a destination and an empty access list");
    }
    if (data.length > EvmTransactionReview.MAX_DATA_BYTES) {
      throw new IllegalArgumentException("Calldata exceeds the review limit");
    }
    Map<String, String> fields = new LinkedHashMap<>();
    fields.put("chainId", chainId.toString());
    fields.put("expectedChainId", expectedChainId.toString());
    fields.put("from", from);
    fields.put("to", destinationSpelling);
    fields.put("valueWei", value.toString());
    fields.put("gasLimit", gasLimit.toString());
    fields.put("maxFeePerGasWei", maxFeePerGas.toString());
    fields.put("maxPriorityFeePerGasWei", maxPriorityFeePerGas.toString());
    fields.put("data", "0x" + NumericUtil.bytesToHex(data));
    Map<String, String> result = new LinkedHashMap<>(EvmTransactionReview.review(fields));
    result.put("nonce", nonce.toString());
    result.put("signingHash", "0x" + NumericUtil.bytesToHex(signingHash(unsignedList())));
    return Collections.unmodifiableMap(result);
  }

  /** Retains the original signature for callers with a 32-bit chain ID. */
  public String sign(int chainIdInt, byte[] privateKey) {
    return sign(BigInteger.valueOf(chainIdInt), privateKey).getSignedTx();
  }

  /** Signs without a network connection; the expected chain ID is checked independently. */
  public TxSignResult sign(BigInteger expectedChainId, byte[] privateKey) {
    requireChainId(expectedChainId);
    List<RlpType> all = unsignedList();
    SignatureData base = EthereumSign.signDigest(signingHash(all), privateKey);
    int yParity = base.getV() - 27;
    if (yParity < 0 || yParity > 1) {
      throw new IllegalStateException("Signer returned an unsupported Ethereum recovery parity");
    }
    all.add(RlpString.create(yParity));
    all.add(RlpString.create(ByteUtil.trimLeadingZeroes(base.getR())));
    all.add(RlpString.create(ByteUtil.trimLeadingZeroes(base.getS())));
    byte[] body = RlpEncoder.encode(new RlpList(all));
    String signed = NumericUtil.bytesToHex(ByteUtil.concat(new byte[] {(byte) TYPE_2}, body));
    return new TxSignResult(signed, NumericUtil.prependHexPrefix(Hash.keccak256(signed)));
  }

  private static byte[] signingHash(List<RlpType> fields) {
    byte[] unsigned = RlpEncoder.encode(new RlpList(fields));
    return Hash.keccak256(ByteUtil.concat(new byte[] {(byte) TYPE_2}, unsigned));
  }

  private void requireChainId(BigInteger expectedChainId) {
    if (!chainId.equals(expectedChainId)) {
      throw new IllegalArgumentException("chainID argument must match transaction chainId");
    }
  }

  private List<RlpType> unsignedList() {
    List<RlpType> result = new ArrayList<>();
    result.add(RlpString.create(chainId));
    result.add(RlpString.create(nonce));
    result.add(RlpString.create(maxPriorityFeePerGas));
    result.add(RlpString.create(maxFeePerGas));
    result.add(RlpString.create(gasLimit));
    result.add(RlpString.create(to));
    result.add(RlpString.create(value));
    result.add(RlpString.create(data));
    List<RlpType> encodedAccessList = new ArrayList<>();
    for (AccessListEntry item : accessList) {
      encodedAccessList.add(item.asRlp());
    }
    result.add(new RlpList(encodedAccessList));
    return result;
  }

  private static BigInteger unsigned(String name, BigInteger value, int bits, boolean positive) {
    if (value == null || value.signum() < (positive ? 1 : 0) || value.bitLength() > bits) {
      throw new IllegalArgumentException(name + " must be " + (positive ? "positive" : "unsigned")
          + " and fit " + bits + " bits");
    }
    return value;
  }

  private static byte[] decodeHex(String name, String value, int expectedLength) {
    Objects.requireNonNull(value, name);
    String hex = value.startsWith("0x") || value.startsWith("0X") ? value.substring(2) : value;
    if ((expectedLength >= 0 && hex.length() != expectedLength * 2)
        || (!hex.isEmpty() && !NumericUtil.isValidHex(hex))
        || hex.startsWith("0x") || hex.startsWith("0X")) {
      throw new IllegalArgumentException(name + " must be well-formed hexadecimal"
          + (expectedLength >= 0 ? " (" + expectedLength + " bytes)" : ""));
    }
    return NumericUtil.hexToBytes(hex);
  }

  /** One access-list address and its storage keys, in signing order. */
  public static final class AccessListEntry {
    private final byte[] address;
    private final List<byte[]> storageKeys;

    public AccessListEntry(String address, List<String> storageKeys) {
      this.address = decodeHex("access-list address", address, 20);
      this.storageKeys = new ArrayList<>();
      for (String key : Objects.requireNonNull(storageKeys, "storageKeys")) {
        this.storageKeys.add(decodeHex("storage key", key, 32));
      }
    }

    private RlpList asRlp() {
      List<RlpType> keys = new ArrayList<>();
      for (byte[] key : storageKeys) {
        keys.add(RlpString.create(key));
      }
      return new RlpList(Arrays.asList(RlpString.create(address), new RlpList(keys)));
    }
  }
}
