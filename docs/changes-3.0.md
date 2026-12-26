# Tokencore 3.0: scope and limits

RC38 adds [public receive-address checks](receive-address-review.md) and
[EVM transaction review](evm-transaction-review.md), including a type-2
unsigned digest. The existing signing APIs remain available. Review is
opt-in and does not authorize or execute transactions.

3.0 is a multi-protocol **offline SDK**, not a hosted wallet, custody system
or a claim of feature equivalence with a consumer wallet. Use the
[capability matrix](chain-capabilities.md) when deciding whether to enable
a particular address, transaction type or network.

- Java 8 remains supported in the core artifact. Install the separate Java
  11+ TON, Cardano and Bitcoin artifacts only if you use them.
- Tested offline payment or signing paths cover EVM, Bitcoin, Bitcoin Cash
  (token-free typed P2PKH spends), TRON (prepared signing and node-assisted
  API), Filecoin (f1 sender, f1/f3 recipients and explicit FEVM invocation),
  Solana, Cosmos SDK, XRP Ledger (classic and X-address), Aptos, Sui, TON
  V4R2/V5R1, Stellar, NEAR, Cardano Conway and a specifically pinned Polkadot
  Asset Hub runtime. Explicit bounded token paths are EVM ERC-20, Solana
  SPL/selected Token-2022, Cosmos CW20, Stellar classic credit, Cardano native
  assets and TON TEP-74. TRON retains node-assisted TRC10/TRC20. Stellar also
  supports a positive-limit classic asset trustline request and explicit
  [muxed payment recipients](stellar-muxed-recipients.md). Older EOS and
  other bitcoin-style adapters are legacy compatibility surfaces, not
  re-certified here per network.
- Sui and NEAR have separate opt-in FIPS 204 ML-DSA-65 paths verified with
  their SDKs. Both include [explicit ML-DSA-65 mnemonic recovery](mldsa65-recovery.md)
  with scheme-specific paths and published or SDK-derived fixtures. These are not
  universal wallet discovery or key-rotation APIs. Their support does not replace other chains' signature schemes
  or establish live settlement. See [read-only network evidence](live-network-readonly.md)
  for the separate protocol activation checks.
- Aptos additionally has opt-in [AIP-137 FIPS 205 SLH-DSA-SHA2-128s](aptos-slh-dsa-128s.md)
  original SingleKey native APT signing and explicit mnemonic recovery,
  validated against official SDK account and transaction fixtures.
  Mainnet/testnet feature activation is not live execution or settlement.
- Candidate distribution uses a Maven-layout CI artifact (a future stable
  GitHub Release ZIP) under the
  io.github.runlaideng group, pinned Maven Central dependencies,
  corresponding GPLv3 source, and checksums. No historical JitPack build is
  required or altered. RC31 added explicit Stellar M-address recipients.
  RC32 adds opt-in [XRPL native Payment NetworkID](xrp-network-id.md) signing
  with classic addresses. RC33 adds opt-in [Stellar CreateAccount](stellar-account-creation.md)
  for a new G-account. RC34 adds the standalone Java 8
  [Bitcoin witness address codec](bitcoin-witness-addresses.md), without
  widening any signer or wallet route. RC35 adds independent, explicitly prefixed
  [SS58 AccountId32 formatting](ss58-accountid32.md), not wider Polkadot signing
  or service support. RC36 adds opt-in [XDC public address conversion](xdc-address-format.md)
  without changing generic EVM rules. RC37 adds standalone [TON public address formatting](ton-public-address.md),
  not masterchain signing. RC27–RC36 coordinates remain frozen.
  This candidate retains correct compile-scope metadata for public EOS4J and Guava types.
  The old service's
  historical tags/cache are not a dependency of this candidate. The EOS
  transport uses patched OkHttp 4.12.1. The
  unused obsolete BIP70 HTTP transport was removed; BIP70 is not a
  Tokencore API.

## Deliberate limits

Offline bytes, decoded intent and signature interoperability are tested;
this is not a live settlement test, external security audit, or production
readiness certification. Network IDs, account state, hashes, nonce or
UTXOs, balance, fees, minimum output and confirmation policies remain the
integrator's responsibility. Examples use deliberately public synthetic
keys; never fund them.

Explicit Solana English BIP-39 restoration and verified CLI keypair import
are supported offline. Keep the original path/passphrase as part of the
user's backup; the keystore does not store them or scan addresses.
There is an offline standalone builder for idempotent SPL/Token-2022 ATA
creation. It does not verify cluster state; use the distinct atomic builder
below to combine a checked transfer with recipient ATA creation.

The optional Java 11+ Bitcoin module implements reviewed BIP86 key-path
PSBTv0 signing for one to four same-key inputs. It does not enable Taproot
by default or implement PSBTv2 or script paths.

TON Wallet V5R1 supports offline native and standard TEP-74 transfer
requests with the reviewed token wallet, explicit gas and no broadcast.
Signed-message fixtures do not establish live settlement.

Cosmos SDK classic ICS-20 signs a source transaction using an explicitly
reviewed transfer channel, sender/receiver prefixes and packet expiry. SDK
wire fixtures do not verify the live channel or recipient credit.

The Polkadot SDK builds a bounded XCM V5 native DOT teleport from Asset Hub
to People only, with two pinned runtime profiles and a signed V4 source
extrinsic. This is not generic XCM routing or a settlement flow.

Solana atomic ATA create + checked transfer now signs one transaction for
classic SPL and a plain Token-2022 profile. The opt-in Token-2022 fee-only
profile binds a reviewed gross, fee and net to `TransferCheckedWithFee`.
The packed JAR is exercised against both programs in LiteSVM, including
rollback after a fee change or insufficient token balance.

Stage these capabilities separately: broader Bitcoin PSBT and Taproot
support; additional Solana Token-2022 extensions; TON extensions, sponsored flows and NFT support; IBC v2 and
relaying/settlement verification; other Polkadot XCM routes and refund handling; additional non-EVM assets
and account types;
and RPC/scan and testnet settlement in applications that provide those
functions. Polkadot runtime changes fail closed until an updated profile
has been reviewed.

The optional Bitcoin module also supports up to four ordered BIP86 inputs
owned by the same internal key in one PSBTv0. The caller independently
reviews every previous output, the whole transaction and the total fee cap.
This is not general PSBT or multi-key support.


Legacy EIP-155 signing supports canonical positive uint64 chain IDs and
encodes the full unsigned recovery value. Existing valid small-chain
signatures and the separate EIP-1559 path remain byte-compatible.
