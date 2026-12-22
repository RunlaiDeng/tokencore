package org.consenlabs.tokencore.wallet.chain;

import com.google.common.collect.ImmutableSet;
import org.bitcoinj.core.NetworkParameters;
import org.consenlabs.tokencore.wallet.model.BIP44Util;
import org.consenlabs.tokencore.wallet.model.ChainType;
import org.consenlabs.tokencore.wallet.model.TokenException;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Thread-safe registry for application-configured EVM and Bitcoin-style UTXO chains.
 * Register definitions at application startup, before using them to derive or sign.
 */
public final class ChainRegistry {

  private static final Set<String> BITCOIN_STYLE_BUILTIN = ImmutableSet.of(
      ChainType.BITCOIN, ChainType.LITECOIN, ChainType.DASH, ChainType.DOGECOIN,
      ChainType.BITCOINCASH, ChainType.BITCOINSV);

  private static final Pattern MNEMONIC_PATH = Pattern.compile("(?i)m(?:/[0-9]+'?)+");

  private static final EvmChainRegistration ETHEREUM =
      new EvmChainRegistration(ChainType.ETHEREUM, 1L, BIP44Util.ETHEREUM_PATH);

  private static final ChainRegistry INSTANCE = new ChainRegistry();

  // Writers build a candidate snapshot before publishing it; readers never see half a catalog.
  private volatile Snapshot snapshot = new Snapshot(Collections.emptyMap(), Collections.emptyMap());

  private ChainRegistry() {}

  public static ChainRegistry getInstance() {
    return INSTANCE;
  }

  static String normalize(String chainType) {
    if (chainType == null) {
      throw new TokenException("chainType must not be null");
    }
    String normalized = chainType.trim().toUpperCase(Locale.ROOT);
    if (normalized.isEmpty()) {
      throw new TokenException("chainType must not be empty");
    }
    return normalized;
  }

  static String normalizeMnemonicPath(String path) {
    String normalized = Objects.requireNonNull(path, "defaultMnemonicPath").trim();
    if (!MNEMONIC_PATH.matcher(normalized).matches()) {
      throw new TokenException("defaultMnemonicPath must specify nonnegative BIP32 components");
    }
    try {
      BIP44Util.generatePath(normalized);
    } catch (IllegalArgumentException e) {
      throw new TokenException("defaultMnemonicPath has an invalid BIP32 component", e);
    }
    return normalized;
  }

  public void registerEvm(EvmChainRegistration registration) {
    registerBatch(Collections.singletonList(registration), Collections.emptyList());
  }

  public void registerUtxo(UtxoChainRegistration registration) {
    registerBatch(Collections.emptyList(), Collections.singletonList(registration));
  }

  synchronized void registerBatch(List<EvmChainRegistration> evm, List<UtxoChainRegistration> utxo) {
    Map<String, EvmChainRegistration> evmCandidate = new HashMap<>(snapshot.evm);
    Map<String, UtxoChainRegistration> utxoCandidate = new HashMap<>(snapshot.utxo);
    for (EvmChainRegistration registration : evm) {
      String key = registration.getChainType();
      if (ChainType.ETHEREUM.equals(key) && ETHEREUM.equals(registration)) {
        continue;
      }
      if (isBuiltIn(key) || utxoCandidate.containsKey(key)) {
        throw new TokenException("chainType is already reserved: " + key);
      }
      EvmChainRegistration existing = evmCandidate.putIfAbsent(key, registration);
      if (existing != null && !existing.equals(registration)) {
        throw new TokenException("Conflicting chain definition: " + key);
      }
    }
    for (UtxoChainRegistration registration : utxo) {
      String key = registration.getChainType();
      if (isBuiltIn(key) || evmCandidate.containsKey(key)) {
        throw new TokenException("chainType is already reserved: " + key);
      }
      UtxoChainRegistration existing = utxoCandidate.putIfAbsent(key, registration);
      if (existing != null && !sameUtxoDefinition(existing, registration)) {
        throw new TokenException("Conflicting chain definition: " + key);
      }
    }
    snapshot = new Snapshot(evmCandidate, utxoCandidate);
  }

  private static boolean isBuiltIn(String key) {
    return ChainType.ETHEREUM.equals(key) || ChainType.TRON.equals(key)
        || ChainType.FILECOIN.equals(key) || ChainType.EOS.equals(key) || ChainType.SOLANA.equals(key)
        || ChainType.COSMOS.equals(key) || ChainType.XRP.equals(key)
        || ChainType.APTOS.equals(key) || ChainType.SUI.equals(key)
        || ChainType.STELLAR.equals(key) || ChainType.NEAR.equals(key)
        || ChainType.POLKADOT_ASSET_HUB.equals(key)
        || BITCOIN_STYLE_BUILTIN.contains(key);
  }

  private static boolean sameUtxoDefinition(UtxoChainRegistration a, UtxoChainRegistration b) {
    NetworkParameters x = a.getNetworkParameters();
    NetworkParameters y = b.getNetworkParameters();
    return a.equals(b) && x.getAddressHeader() == y.getAddressHeader()
        && x.getP2SHHeader() == y.getP2SHHeader()
        && x.getDumpedPrivateKeyHeader() == y.getDumpedPrivateKeyHeader()
        && x.getBip32HeaderPub() == y.getBip32HeaderPub()
        && x.getBip32HeaderPriv() == y.getBip32HeaderPriv()
        && x.getGenesisBlock().getHash().equals(y.getGenesisBlock().getHash());
  }

  public EvmChainRegistration getEvmRegistration(String chainType) {
    String key = normalize(chainType);
    return ChainType.ETHEREUM.equals(key) ? ETHEREUM : snapshot.evm.get(key);
  }

  public UtxoChainRegistration getUtxoRegistration(String chainType) {
    return snapshot.utxo.get(normalize(chainType));
  }

  public boolean isRegisteredEvm(String chainType) {
    return getEvmRegistration(chainType) != null;
  }

  public boolean isRegisteredUtxo(String chainType) {
    String key = normalize(chainType);
    return BITCOIN_STYLE_BUILTIN.contains(key) || snapshot.utxo.containsKey(key);
  }

  public ChainFamily resolveFamily(String chainType) {
    String key = normalize(chainType);
    Snapshot current = snapshot;
    if (ChainType.ETHEREUM.equals(key) || current.evm.containsKey(key)) {
      return ChainFamily.EVM;
    }
    if (ChainType.TRON.equals(key)) {
      return ChainFamily.TRON;
    }
    if (ChainType.FILECOIN.equals(key)) {
      return ChainFamily.FILECOIN;
    }
    if (ChainType.EOS.equals(key)) {
      return ChainFamily.EOS;
    }
    if (ChainType.SOLANA.equals(key)) {
      return ChainFamily.SOLANA;
    }
    if (ChainType.COSMOS.equals(key)) {
      return ChainFamily.COSMOS;
    }
    if (ChainType.XRP.equals(key)) {
      return ChainFamily.XRP;
    }
    if (ChainType.APTOS.equals(key)) {
      return ChainFamily.APTOS;
    }
    if (ChainType.STELLAR.equals(key)) {
      return ChainFamily.STELLAR;
    }
    if (ChainType.POLKADOT_ASSET_HUB.equals(key)) {
      return ChainFamily.POLKADOT_ASSET_HUB;
    }
    if (ChainType.NEAR.equals(key)) {
      return ChainFamily.NEAR;
    }
    if (ChainType.SUI.equals(key)) {
      return ChainFamily.SUI;
    }
    if (BITCOIN_STYLE_BUILTIN.contains(key) || current.utxo.containsKey(key)) {
      return ChainFamily.BITCOIN_STYLE_UTXO;
    }
    throw new TokenException("Unsupported chain type: " + key);
  }

  public boolean isSupportedChainType(String chainType) {
    try {
      resolveFamily(chainType);
      return true;
    } catch (TokenException e) {
      return false;
    }
  }

  public long getEvmChainId(String chainType) {
    EvmChainRegistration registration = getEvmRegistration(chainType);
    if (registration == null) {
      throw new TokenException("Not an EVM chain type: " + chainType);
    }
    return registration.getChainId();
  }

  public String getDefaultMnemonicPath(String chainType) {
    String key = normalize(chainType);
    Snapshot current = snapshot;
    if (ChainType.ETHEREUM.equals(key)) {
      return ETHEREUM.getDefaultMnemonicPath();
    }
    EvmChainRegistration evm = current.evm.get(key);
    if (evm != null) {
      return evm.getDefaultMnemonicPath();
    }
    if (ChainType.TRON.equals(key)) {
      return BIP44Util.TRON_PATH;
    }
    if (ChainType.FILECOIN.equals(key)) {
      return BIP44Util.FILECOIN_PATH;
    }
    if (ChainType.EOS.equals(key)) {
      return BIP44Util.EOS_LEDGER;
    }
    UtxoChainRegistration utxo = current.utxo.get(key);
    return utxo == null ? null : utxo.getDefaultMnemonicPath();
  }

  private static final class Snapshot {
    private final Map<String, EvmChainRegistration> evm;
    private final Map<String, UtxoChainRegistration> utxo;

    private Snapshot(Map<String, EvmChainRegistration> evm, Map<String, UtxoChainRegistration> utxo) {
      this.evm = Collections.unmodifiableMap(evm);
      this.utxo = Collections.unmodifiableMap(utxo);
    }
  }
}
