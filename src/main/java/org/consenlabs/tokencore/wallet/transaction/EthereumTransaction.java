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
import java.util.List;
import java.util.regex.Pattern;

/**
 * Transaction class used for signing transactions locally.<br>
 * For the specification, refer to p4 of the <a href="http://gavwood.com/paper.pdf">
 * <p>
 * yellow paper</a>.
 */
public class EthereumTransaction implements TransactionSigner {

  private static final Pattern LEGACY_CHAIN_ID = Pattern.compile("[1-9][0-9]{0,19}");
  private static final int CHAIN_ID_BITS = 64;
  private static final byte[] EMPTY = new byte[0];

  private BigInteger nonce;
  private BigInteger gasPrice;
  private BigInteger gasLimit;
  private String to;
  private BigInteger value;
  private String data;

  public EthereumTransaction(BigInteger nonce, BigInteger gasPrice, BigInteger gasLimit, String to,
                             BigInteger value, String data) {
    this.nonce = nonce;
    this.gasPrice = gasPrice;
    this.gasLimit = gasLimit;
    this.to = to;
    this.value = value;

    if (data != null) {
      this.data = NumericUtil.cleanHexPrefix(data);
    }
  }

  public BigInteger getNonce() {
    return nonce;
  }

  public BigInteger getGasPrice() {
    return gasPrice;
  }

  public BigInteger getGasLimit() {
    return gasLimit;
  }

  public String getTo() {
    return to;
  }

  public BigInteger getValue() {
    return value;
  }

  public String getData() {
    return data;
  }

  /**
   * Signs a protected EIP-155 transaction. The chain identifier is an ASCII decimal
   * positive uint64 without a leading zero, sign, whitespace, or alternate radix.
   */
  @Override
  public TxSignResult signTransaction(String chainID, String password, Wallet wallet) {
    BigInteger chainId = parseChainId(chainID);
    String expectedAddress = WalletSigningIdentity.requireEvmWallet(wallet, chainId);
    byte[] privateKey = wallet.decryptMainKey(password);
    try {
      WalletSigningIdentity.confirmEvmKey(expectedAddress, privateKey);
      return sign(chainId, privateKey);
    } finally {
      if (privateKey != null) Arrays.fill(privateKey, (byte) 0);
    }
  }

  String signTransaction(int chainId, byte[] privateKey) {
    return sign(BigInteger.valueOf(chainId), privateKey).getSignedTx();
  }

  /** Signs a protected legacy transaction offline; no provider, broadcast, or key ownership transfer. */
  public TxSignResult sign(BigInteger chainId, byte[] privateKey) {
    requireChainId(chainId);
    if (privateKey == null || privateKey.length != 32) {
      throw new IllegalArgumentException("Expected a 32-byte Ethereum signing key");
    }
    byte[] signingPayload = encodeProtected(chainId, EMPTY, EMPTY);
    SignatureData signature = EthereumSign.signMessage(signingPayload, privateKey);
    int parity = signature.getV() - 27;
    if (parity < 0 || parity > 1) {
      throw new IllegalStateException("Signer returned an unsupported Ethereum recovery parity");
    }
    // Even a uint64 chain ID can require a 66-bit encoded v.
    BigInteger v = chainId.shiftLeft(1).add(BigInteger.valueOf(35L + parity));
    String signedTx = NumericUtil.bytesToHex(encodeProtected(v, signature.getR(), signature.getS()));
    return new TxSignResult(signedTx, calcTxHash(signedTx));
  }

  static BigInteger parseChainId(String decimal) {
    if (decimal == null || decimal.length() > 20 || !LEGACY_CHAIN_ID.matcher(decimal).matches()) {
      throw new IllegalArgumentException("Expected a canonical positive decimal Ethereum chain ID");
    }
    return requireChainId(new BigInteger(decimal));
  }

  private static BigInteger requireChainId(BigInteger chainId) {
    if (chainId == null || chainId.signum() <= 0 || chainId.bitLength() > CHAIN_ID_BITS) {
      throw new IllegalArgumentException("Legacy Ethereum chain ID must be a positive uint64");
    }
    return chainId;
  }

  private byte[] encodeProtected(BigInteger chainIdOrV, byte[] r, byte[] s) {
    List<RlpType> values = asRlpValues(null);
    values.add(RlpString.create(chainIdOrV));
    values.add(RlpString.create(ByteUtil.trimLeadingZeroes(r)));
    values.add(RlpString.create(ByteUtil.trimLeadingZeroes(s)));
    return RlpEncoder.encode(new RlpList(values));
  }

  String calcTxHash(String signedTx) {
    return NumericUtil.prependHexPrefix(Hash.keccak256(signedTx));
  }

  byte[] encodeToRLP(SignatureData signatureData) {
    List<RlpType> values = asRlpValues(signatureData);
    RlpList rlpList = new RlpList(values);
    return RlpEncoder.encode(rlpList);
  }

  List<RlpType> asRlpValues(SignatureData signatureData) {
    List<RlpType> result = new ArrayList<>();

    result.add(RlpString.create(getNonce()));
    result.add(RlpString.create(getGasPrice()));
    result.add(RlpString.create(getGasLimit()));

    // an empty to address (contract creation) should not be encoded as a numeric 0 value
    String to = getTo();
    if (to != null && to.length() > 0) {
      // addresses that start with zeros should be encoded with the zeros included, not
      // as numeric values
      result.add(RlpString.create(NumericUtil.hexToBytes(to)));
    } else {
      result.add(RlpString.create(""));
    }

    result.add(RlpString.create(getValue()));

    // value field will already be hex encoded, so we need to convert into binary first
    byte[] data = NumericUtil.hexToBytes(getData());
    result.add(RlpString.create(data));

    if (signatureData != null && signatureData.getV() > 0) {
      result.add(RlpString.create(signatureData.getV()));
      result.add(RlpString.create(ByteUtil.trimLeadingZeroes(signatureData.getR())));
      result.add(RlpString.create(ByteUtil.trimLeadingZeroes(signatureData.getS())));
    }

    return result;
  }
}
