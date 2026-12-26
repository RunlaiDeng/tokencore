# Tokencore

Java library for wallet address derivation, encrypted local keystores, and
transaction signing. This is a library, not a custody service, blockchain node,
transaction broadcaster, or production security audit.

## 30-second quick start

Use a **full JDK 21 or 25** (no separate Gradle installation). The library jar
targets the Java 8 API and bytecode for older consumers.

```bash
git clone https://github.com/RunlaiDeng/tokencore.git
cd tokencore
./gradlew quickStart
./gradlew clean build
```

On Windows use `gradlew.bat`. The walkthrough derives two addresses and signs
one EIP-1559 example entirely offline. Its key is deliberately public; never
fund any address it derives. The Gradle wrapper will fetch build dependencies
on its first run. It does not contact blockchain networks during the example
or tests. Developers can opt into the separate [read-only network checks](docs/live-network-readonly.md).

中文快速开始：安装完整的 JDK 21 或 25，运行 `./gradlew quickStart` 查看
离线示例，运行 `./gradlew clean build` 构建与测试。示例仅用公开测试密钥，
不会广播交易；不要给示例地址转账。

## Review before signing

RC38 adds two keyless, local review APIs in the core JAR. They take public
data only. Use the exact chain and network you selected independently.

- [ReceiveAddressReview](docs/receive-address-review.md) checks nine address
  families and surfaces routing fields such as an XRP destination tag or a
  Stellar muxed ID. An address can be valid on several networks.
- [EvmTransactionReview](docs/evm-transaction-review.md) decodes common
  payment, approval, NFT and permit call shapes and calculates execution fee
  caps in wei. For type 2 transactions use `tx.review(expectedChainId, from)`
  to include the unsigned signing hash from that same transaction. Unknown
  code, token decimals, authorization and balance changes need separate checks.

中文：先独立选择网络，再用公开字段核对收款地址、授权对象和费用上限。
这些方法不读取私钥，也不会连接节点。合约行为、实际到账和地址归属须另行核验。

## What is implemented

| Family | Address / wallet | Transaction notes |
|---|---|---|
| Ethereum and registered EVM chains | Ethereum-format addresses and BIP32/BIP44-derived wallets | Legacy, EIP-1559 and standard ERC-20 transfer; EIP-712 typed data is separate |
| TON public address format | [Basechain and masterchain raw/friendly conversion](docs/ton-public-address.md) | Format only; optional wallet remains basechain-only |
| XDC address format | Explicit [`xdc` and `0x` public address conversion](docs/xdc-address-format.md) | Format only; no XDC-specific signer, RPC or Wallet route |
| Bitcoin | Legacy Base58, nested SegWit, native P2WPKH and a separate [public witness address codec](docs/bitcoin-witness-addresses.md) | Legacy signing remains; native P2WPKH uses explicit reviewed UTXOs and fee |
| Bitcoin Taproot (optional Java 11+ module) | BIP86 key-path output script | Offline review-gated PSBTv0 signing and finalization for one to four same-key BIP86 inputs; P2TR/P2WPKH destinations |
| Bitcoin-style adapters | Litecoin, Dogecoin, Dash, Bitcoin SV, and registered address parameters | Registering parameters does not establish chain-specific transaction or consensus compatibility |
| Bitcoin Cash | Explicit P2PKH, P2SH20/32 CashAddress | Offline native BCH P2PKH spend, FORKID+UTXOS signatures verified in independent BCH VM |
| TRON | TRON address derivation | Node-assisted TRX/TRC-10/TRC-20 methods, plus a separate offline signer for reviewed, prepared transactions |
| Filecoin | Protocol-1 addresses and encrypted keys | Offline secp256k1 source to native f1/f3 or explicit FEVM recipient, canonical CBOR, CIDv1 and recoverable RSV signature |
| Solana | Base58 addresses, explicit English BIP-39 paths and verified CLI keypair import | Offline SOL, checked SPL/restricted Token-2022, standalone ATA creation or atomic create + pay with an explicit fee profile; legacy or static-key v0 |
| Cosmos SDK | Standard secp256k1 Bech32 account addresses | Offline bank `MsgSend`, reviewed classic ICS-20 `MsgTransfer`, and CW20 payment with direct sign mode |
| XRP Ledger | Ed25519 classic addresses and checked X-addresses | Offline native XRP Payment with expiry and optional or X-address destination tag; opt-in [signed NetworkID](docs/xrp-network-id.md) with classic recipients |
| Aptos | Ed25519 or opt-in AIP-137 SLH-DSA-SHA2-128s original SingleKey address; explicit SLH-DSA mnemonic recovery | Offline native APT transfer with explicit chain ID, sequence, gas and expiry |
| Sui | Ed25519 or opt-in ML-DSA-65 addresses from raw seeds; explicit ML-DSA-65 mnemonic recovery | Offline native SUI transfer with an explicit gas object, budget and expiry epoch |
| TON (optional Java 11 module) | Basechain Wallet V4R2 and Wallet V5R1 Ed25519 raw/friendly addresses | Offline deployed-wallet native send; V5R1 also supports a standard TEP-74 Jetton transfer request |
| Stellar | Ed25519 G-addresses from raw seeds and explicit M-address recipients | Offline native XLM, classic issued-asset holder payment, positive-limit trustlines and explicit [unsponsored account creation](docs/stellar-account-creation.md) |
| NEAR | Native Ed25519 implicit accounts and existing named accounts; explicit ML-DSA-65 mnemonic recovery | Offline native NEAR V0 transfer; optional NEP-645 ML-DSA-65 for an authorized named account |
| Cardano (optional Java 11 module) | Key-backed Shelley enterprise, reviewed Shelley base/enterprise recipients | Offline native ADA and native-asset Conway payments from explicitly selected UTXOs |
| Polkadot Asset Hub | SS58 prefix 0 AccountId32; Ed25519 raw seed. Separate [public format codec](docs/ss58-accountid32.md) supports explicit SS58 prefixes. | Offline native DOT keep-alive and one pinned XCM V5 DOT signer to People (1004); no broadcast |
| EOS | Existing legacy adapter | Retained for compatibility; no living-network revalidation in this candidate |

The core JAR has no Taproot or PSBT signer; the optional Bitcoin module
implements only the bounded flow listed above. Recognizing a P2WSH or Taproot
address does not enable spending through the codec. No capability is implied
for general PSBT, Solana address lookup tables, additional Token-2022
extensions, or other transaction formats not listed above. Use
`ChainCapabilities.describe(chainType)` and the [coverage matrix](docs/chain-capabilities.md)
instead of assuming that an address handler implies RPC, indexing, or full
wallet support.

## Use the library

This candidate builds `io.github.runlaideng:tokencore:3.0.0-rc.38`; see
[release verification](docs/release.md) and the [3.0 scope and limits](docs/changes-3.0.md) before choosing an artifact. The
historical distribution is not used by this checkout. All transitive dependencies
resolve from Maven Central. The library itself is not published to Maven Central.

Build and test without any GitHub token:

```bash
./gradlew clean build releaseBundle
python3 scripts/stage-release-assets.py --version 3.0.0-rc.38 --source-commit "$(git rev-parse HEAD)"
(cd build/release-assets && sha256sum --check SHA256SUMS)
```

After verification, extract the Maven ZIP to a controlled local directory and
configure that directory as a Maven repository restricted to
`io.github.runlaideng:tokencore` and, if needed, the optional
`io.github.runlaideng:tokencore-ton`, `io.github.runlaideng:tokencore-cardano`, or
`io.github.runlaideng:tokencore-bitcoin`. Do not put a different historical tokencore
artifact on the same runtime classpath.

### Configure chains before loading wallets

```java
import org.consenlabs.tokencore.wallet.chain.ChainCatalogLoader;

ChainCatalogLoader.registerAllFromJson(
    "[{\"chainType\":\"BASE_SEPOLIA\",\"family\":\"EVM\",\"chainId\":84532,\"slip44\":60}]");
```

Keep each application-defined chain name stable and unique. Names are normalized
independently of system locale. Conflicts and invalid rows reject the complete
catalog; an identical definition can be loaded again. Built-in names cannot be
reassigned. Review the numeric chain ID and intended derivation path before
loading a catalog. A new entry cannot by itself verify an RPC endpoint or
implement a new chain's rules.

### Sign a prepared EVM transaction offline

Construct `Eip1559Transaction` with the chain ID, nonce, priority fee, max fee,
gas limit, destination, value in wei, and calldata. An overload accepts an
EIP-2930-style access list. Use `sign(expectedChainId, privateKeyBytes)` for
unprefixed raw hex and the transaction hash; the chain ID is checked before
signing. For wallet-backed EIP-155 and EIP-1559 signing, use
`signTransaction(decimalChainId, password, wallet)`. The ID must be canonical
positive ASCII decimal. An ordinary Ethereum wallet remains usable on the
explicit EVM chain you select; a wallet for a named, registered EVM chain
must match that chain's registered ID. Both methods require the recorded EVM
address to match the decrypted key. The previous EIP-1559 `sign(int, byte[])`
entry point also remains available.

Use `TronTransaction.signPreparedTransaction(unsignedTx, privateKeyBytes)` for
offline TRON signing. It returns protobuf bytes as hex and the raw transaction
hash, not a JSON or debug string. It does not fetch a reference block or
authorize transaction intent. The caller must independently review the
prepared payload, amounts, fees, chain context and expiration. The older
node-assisted signing methods keep their legacy return format. They
require a TRON wallet and a `from` address matching the recorded owner and
decrypted key before contacting the RPC. The owner accepts Base58Check and
the equivalent 21-byte `41`-prefixed hex with optional `0x`.

For a TRC-20 transfer, use
`signTrc20Transaction(chainId, password, wallet, feeLimitSun)` with an
explicit positive Energy budget. The TRC-20 constructor accepts
`BigInteger` values from zero through `2^256 - 1` in token base units, with
no rounding or automatic decimals conversion. The `long` overload remains
available; TRX and TRC-10 amounts still use `long`. Match the signing method
to the constructor so a token transfer cannot accidentally use a different
transfer kind. Trident builds the transfer; the signer
checks the exact owner, token contract, recipient and token amount, fee limit,
single-contract envelope and recomputed transaction hash before signing.
This method returns the same legacy debug-string format and never broadcasts.
The older no-budget overload is deprecated and accepts only a zero fee
limit, which may not be sufficient for execution. The checks do not validate
chain state, contract behavior, reference block freshness or finalization.
Use a trusted RPC for the intended network: TRON's legacy `chainId` argument
is not an EVM-style network binding. See the
[TRON transaction specification](https://developers.tron.network/docs/tron-protocol-transaction)
for the reference block and fee fields, and the
[TRC-20 interface](https://developers.tron.network/docs/trc20-protocol-interface)
for amount and decimals semantics.

### Sign EIP-712 typed data offline

Pass already parsed EIP-712 v4 data to
`TypedDataSigner.signTypedDataV4Hex(jsonNode, privateKeyBytes)`. Its output is a
65-byte recoverable signature in unprefixed hex. `Eip712Hasher.hashTypedDataV4`
returns the digest if signing is handled separately.

Every declared `int8`–`int256` or `uint8`–`uint256` value must fit its width.
Use an exact JSON integer, a decimal string such as `"9007199254740993"`, or a
nonnegative `0x` integer string. Decimal strings must use ASCII digits without
leading zeros, plus signs or whitespace; negative numbers use a leading minus.
Floating point/exponent JSON nodes, missing/null/undeclared fields, coercion
between JSON types, malformed byte strings and wrong fixed-array sizes are
rejected. Fixed-length and dynamic nested arrays and structs follow EIP-712
hashing, with value nesting limited to 64 levels.

When reading untrusted JSON, configure the parser to reject duplicate keys
(for Jackson, enable `JsonParser.Feature.STRICT_DUPLICATE_DETECTION`); a
`JsonNode` cannot recover keys previously discarded by the parser. Review the
expected domain, verifying contract, chain, operations and expiry before
signing. The SDK hashes the supplied domain; it does not tell you whether
the requested authorization is safe or provide application-level replay protection.

### Import a Web3 V3 keystore offline

With a local identity initialized, use `WalletManager.importWalletFromKeystore(
metadata, json, password, false)` for an Ethereum V3 keystore. An absent
`address` is valid: the wallet derives it after verifying the password.
If present it must match the locally derived address. Before receiving funds,
compare the derived address with a trusted backup or independent record. A wrong password
returns `mac_unmatch`; invalid formats are rejected before key derivation.
This also applies to lookup via `findWalletByKeystore`. Solana still
requires an exact matching declared address.

The importer accepts AES-128-CTR, PBKDF2-HMAC-SHA256 or scrypt, and retains
legacy AES-128-CBC reading. KDF output is 32–64 bytes with 1–1024 bytes of
salt. The import budget is at most two million PBKDF2 iterations across
SHA-256 output blocks, or 256 MiB of scrypt ROM, plus its bounded scratch
space; scrypt requires a power-of-two order and limits aggregate work.
These are local compatibility/resource ceilings, not recommendations for
generating keystores. Existing exports retain their format and KDF settings.
New passwords are encoded as supplied UTF-8 without normalization. Reads
on legacy non-UTF-8 runtimes can also authenticate a historical export made
with that platform charset.

### Raw secp256k1 key support

The raw Ethereum, Filecoin, TRON, Cosmos and native Bitcoin routes use
exactly 32 unsigned key bytes. Hexadecimal input to the modern key
validator accepts 64 ASCII hex digits with an optional 0x prefix. The
supported scalar interval is the full SEC 1 range from 1 through n−1; the SDK
does not reduce invalid values modulo the curve order. Never use public
boundary fixtures as production keys.

The RC28 compatibility research inherited by this candidate migrates the ordinary legacy Bitcoin-family
byte/hex and WIF address paths, reconstructed software signing keys, and
legacy EOS K1 public-key derivation to the maintained scalar provider too.
The legal scalar 1 endpoint now works on those tested paths; invalid values
are not reduced. Short unsigned legacy address inputs are still padded, but
overlong or malformed encodings are rejected. The Bitcoin-family network
prefix and WIF compression semantics and historical offline transaction
bytes are preserved in tested fixtures. The six older internal transaction
entry points are not substitutes for the explicit native SegWit, optional
Taproot, or BCH-specific APIs.

The older private HD derivation and identity format, publicly selected
SpongyCastle signer classes, EOS4J dependency and externally supplied ECKey
signers still have separate migration limits. See the [RC28 research acceptance record](docs/research/rc28-legacy-key-boundary-2026-12-24/README.md).
Offline address/signature compatibility does not establish network settlement
or independently audited custody.

RC29 further makes legacy mnemonic password changes verify the existing
authenticated key, address and HD xpub, reject inconsistent recovery
metadata and preserve the requested original file ID even when another
valid historical record has the same address. HD receive derivation
checks the public account's initial address first. This is an explicit
same-identity guard, not a new HD algorithm, recovery/identity migration
or proof that two simultaneously altered public fields are authenticated.
See the [RC29 candidate acceptance evidence](docs/research/rc29-wallet-rotation-integrity-2026-12-24/README.md).
RC30 extends the same-identity guard to existing raw V3 (including recognized
version 1) and all supported existing mnemonic records. It rotates exactly the
requested ID's original matching backup, preserves its known non-secret metadata
and legal address spelling, and rejects unknown extensions, conflicting identity
metadata or stale loaded records instead of guessing or rewriting accounts.
Recognized auxiliary mnemonic bytes are re-encrypted with the new password.
Current and legacy EOS wallet password rotation remains explicitly unsupported.
The exact format/compatibility boundaries and public synthetic tests are in the
[RC30 unified rotation evidence](docs/research/rc30-unified-wallet-rotation-2026-12-24/README.md).
Frozen official RC28/RC29 artifacts contain reproduced integrity defects;
do not deploy them as fully accepted wallet candidates.

### Native SegWit on Bitcoin

`BitcoinNativeSegwitAddressCreator` handles v0 P2WPKH (`bc1q`, `tb1q`,
or `bcrt1q`), distinct from the legacy P2SH-wrapped wallet format.
`BitcoinNativeSegwitPayment` signs explicitly reviewed native P2WPKH UTXOs
from one controlled key, with an explicit amount and fee. Change returns to
the same address. Obtain the outpoint, scriptPubKey and amount for each UTXO
from a trusted node or equivalent verified source. The library does not check
the UTXO set, relay policy, fee market or confirmations. The result includes
signed hex, txid and wtxid. P2WSH, Taproot, PSBT, RBF and other script types are
not covered by this entry point.

### TON Wallet V5R1 and Jettons (optional)

The Java 11 `tokencore-ton` module keeps Wallet V4R2 and adds
`TonV5R1Transfer` for active, workchain-0 wallets using the client wallet ID
scheme. Choose mainnet/testnet and the original subwallet number explicitly;
they affect the wallet's address. The signer requires the matching public
address, a positive, independently confirmed `seqno`, and an absolute
expiry. It derives and checks the address before signing.

`TonV5R1Transfer.nativePayment(...)` prepares one native message.
`TonV5R1Transfer.jettonPayment(...)` prepares one
[TEP-74 transfer request](https://github.com/ton-blockchain/TEPs/blob/master/text/0074-jettons-standard.md);
verify the sender's jetton wallet using the token master's
`get_wallet_address` and that wallet's `get_wallet_data`. Pass the correct
master, owner, jetton amount in base units, explicit attached and forwarded
TON, and a query ID. A `ReviewedJettonWallet` records this caller review,
not a proof. The SDK doesn't check balances, fees, or whether a jetton is
the token the caller intended. External-message hash and signed BOC do not
mean on-chain acceptance or token receipt. No gasless flow or extensions.
The official SDK wire fixtures are tested in Java. Optionally reproduce the
wallet-side execution in the in-memory TVM with
`(cd ton/interop && npm ci --ignore-scripts && npm test)` (no node or real tokens).

### Reviewed Bitcoin Taproot spends (optional)

`tokencore-bitcoin` (Java 11+) binds a reviewed BIP86 key-path PSBTv0 to the
exact unsigned transaction. The legacy `BitcoinTaprootPsbt.signReviewed(...)`
still accepts one trusted prevout. For one to four inputs owned by the same
internal key, `signReviewedInputs(...)` requires the independently confirmed,
ordered txids, indexes, values and P2TR scripts, plus an absolute total fee
ceiling. It supports one or two P2TR/P2WPKH outputs and default sighash only.
It never broadcasts. See the [reviewed multi-input guide](docs/bitcoin-taproot-multi-input.md);
script paths, PSBTv2, other PSBT metadata and multiple keys are not supported.

Its Schnorr and transaction implementation come from ACINQ Bitcoin SDK
0.34.2 and Bitcoin Core libsecp256k1 through ACINQ JNI 0.26.0. The native
dependency is confined to the optional module; Linux x86-64 is tested. Core Java 8 users do not load it.

### Token payments on EVM and Solana

`Erc20Transfer.build(...)` builds the standard `transfer(address,uint256)`
type-2 transaction with zero native value. Give the independently verified
token contract and recipient, raw token amount, chain ID, nonce and fees.
The signer checks the expected chain. Decimals, contract behavior, allowance
and balances have to be confirmed elsewhere; signing the bytes does not
mean the token transfer succeeded.

For protected legacy EVM transactions, `EthereumTransaction.sign(BigInteger, seed)`
accepts positive uint64 chain IDs without narrowing. The encrypted-wallet
entry point accepts the same range as canonical decimal text. See
[legacy EIP-155 chain binding](docs/evm-legacy-eip155.md); this does not
change EIP-1559 or extend any separate application chain catalog.

`SolanaTokenTransfer` builds a `TransferChecked` instruction for **existing
token accounts**, not bare recipient wallet addresses. Supply the fee
payer/authority, source and destination token accounts, mint, mint decimals,
amount in base units and recent blockhash, and choose the classic Token
Program or limited **Token-2022** mode. The latter is only for transfers not
requiring any extension data, extra account, or extra instruction. Neither
mode automatically provisions accounts, selects a token program, supports
multisig, or sends anything. `SolanaTokenTransfer.betweenExistingAssociatedAccounts(...)`
derives two standard ATAs for a checked transfer, but requires both to exist.

Use the separate `SolanaAssociatedTokenAccount` builder to sign one
[CreateIdempotent instruction](https://solana.com/developers/docs/tokens/basics/create-token-account).
It derives the address from the owner, exact token program and mint, then
prepares ATA creation for the payer or another owner. Program-owned
addresses require explicit opt-in. The payer covers rent for new accounts.
This SDK cannot check rent, mint owner, balance, account existence, or
confirmation. That standalone builder never pays a recipient.

For a single transaction that works whether the recipient ATA is already
present or still absent, use `SolanaAtomicTokenPayment`. It derives both
canonical ATAs, validates reviewed mint/token-account snapshots, and signs
CreateIdempotent and TransferChecked together. The sender pays any new ATA
rent in addition to the transaction fee. See the
[exact scope and local rollback proof](docs/solana-atomic-token-payment.md).
The separate Token-2022 fee profile quotes gross, expected fee and net before
using `TransferCheckedWithFee`; it accepts only a reviewed fee-only mint,
not arbitrary token extensions.

### Bitcoin Cash native P2PKH payments

Use `BitcoinCashAddress` for canonical, explicitly network-prefixed CashAddress
and `BitcoinCashPayment` for reviewed native BCH-only P2PKH inputs with
compressed secp256k1 keys. The signer uses ALL | FORKID | UTXOS (0x61), binding
every previous-output value and script. Exact fees and change are reviewed,
and independent BCH VM fixtures verify signed transaction bytes and input
ownership. The old BitcoinTransaction signing routes now fail closed for BCH
rather than emit BTC-format signatures; existing legacy address/keystore IDs
are unchanged. No CashTokens/SLP or arbitrary script signing is provided.
See the [BCH payment guide](docs/bitcoin-cash-native.md).

### Filecoin and Solana offline transfers

`FileTransaction` takes an explicit nonce, gas limit, fee cap and premium;
validate those against your own node policy before signing. Supports native
transfers from protocol-1 addresses to protocol-1 or protocol-3 (BLS) recipients
on the same indicated network. For the legacy three-argument constructor, call
`withGas(...)` to supply the missing fields; neither constructor guesses fees
or sends anything. The returned hash is the legacy signing digest; obtain the
unsigned CID with `unsignedMessageCid()`.

For an ordinary Filecoin FEVM `f410f/t410f` or Ethereum-style `0x` recipient,
use the explicitly network-prefixed `FilecoinEvmAddress` and
`FileTransaction.toEvmRecipient(...)`. This uses Filecoin-native gas units and
the required InvokeEVM method with no calldata; the normal bare-transfer
constructor deliberately rejects FEVM recipients. The receiver's contract code
may execute, so verify the intended network and receiver behavior beforehand.
[See exact API and interop boundaries](docs/filecoin-recipients.md).
This is not BLS/delegated-source signing, a cross-chain bridge or a broadcast API.

For Solana, signing accepts only a 32-byte Ed25519 seed. Convert an English
BIP-39 phrase with `SolanaKeyMaterial.deriveSeed(mnemonic, passphrase, path)` or
a Solana CLI export with `SolanaKeyMaterial.decodeCliKeypairJson(json)`. Use
the exact original hardened path and verify the public address before import;
different paths and BIP-39 passphrases produce different wallets. The
Cookbook path for account 0 is `m/44'/501'/0'/0'`, not a universal default.
`WalletManager.importSolanaSeed(...)` stores only the selected encrypted seed,
not the phrase, path, or passphrase. Do not log key material; clear mutable
seed/passphrase buffers after use.

Construct `SolanaTransfer` with a fee payer, recipient,
positive lamports, a recent blockhash obtained from the intended cluster, and
`LEGACY` or `V0_STATIC_ACCOUNTS`. The signer checks that the seed belongs to the
fee payer and returns a base64 transaction and base58 transaction signature.
This does not fetch blockhashes, estimate fees, sign multiple payers, or send
to a node.

### Standard CosmWasm CW20 transfer (offline)

`CosmosCw20Transfer` signs one fixed `transfer` message to a reviewed CW20
contract, with raw positive Uint128 token units and no attached bank coins.
Canonical legacy 20-byte or modern 32-byte same-prefix contract addresses are
supported; sender and recipient remain standard 20-byte account addresses.
The caller must independently validate the actual chain ID, deployed
contract/interface and recipient, fees, account sequence and expiry. No
arbitrary execution, allowances, `send` receiver hooks or live settlement.
See [CW20 payment guide](docs/cosmos-cw20.md).

### Classic Cosmos IBC transfer (offline)

`CosmosIbcTransfer` signs one [ICS-20 v1 transfer](https://github.com/lfdt-ibc/ibc-go/blob/main/proto/ibc/applications/transfer/v1/tx.proto)
on a caller-reviewed `transfer/channel-N` route. Verify the source channel
against its counterparty client, then supply the exact source and destination
chain IDs and account prefixes. Destination chain identity is verified by that
route review, not embedded in the signed message. Only standard 20-byte
Cosmos account addresses are accepted.

Use the source-chain account number, sequence, gas and fee. Supply the
absolute packet expiry with `Timeout.atInstant(...)`, exact Unix nanoseconds,
counterparty revision height, or both limits. This packet timeout is separate
from the source transaction's optional timeout height. For a voucher, use
the sending chain's verified `ibc/UPPERCASE_TRACE_HASH` denomination.
The returned hash identifies the signed source-chain transaction, not an
IBC packet acknowledgement or destination credit. No packet memo, routing,
IBC v2, broadcast, relaying, refunds, or settlement verification.

### Cosmos SDK and XRP Ledger offline payments

`CosmosBankSend` builds a single-signer `cosmos.bank.v1beta1.MsgSend` for
standard secp256k1 SDK accounts. Supply the network's HRP, exact consensus chain
ID, account number, sequence, fees, and gas. The signer checks the chain ID and
derived sender address. It returns base64 protobuf `TxRaw` and the SHA-256
transaction ID. Ethermint accounts, IBC transfers and contract calls are out of
scope for this entry point.

`XrpPayment` takes classic addresses, positive XRP drops, explicit fee,
sequence, a last-ledger upper bound, and an optional destination tag. It signs
an ordinary XRPL Payment from a raw 32-byte Ed25519 signing seed, not the
human-readable family seed. The sender must match the signing key. It returns
a canonical hex transaction blob and its ID. The explicit
`XrpPayment.toXAddress` entry point validates the recipient's X/T prefix against
the intended network and preserves its embedded tag. See the
[XRP X-address guide](docs/xrp-x-address.md). Issued assets, sidechains
requiring NetworkID, and multisig are not implemented. Obtain and verify fees,
sequence and ledger state independently on the intended network.

### Aptos and Sui offline transfers

`AptosTransfer` builds a native APT transfer for an unrotated Ed25519
account. Supply the sender, recipient, amount in octas, sequence, gas options,
expiration timestamp and network chain ID. The signer rejects a wrong chain
ID or a signing key that does not derive the sender address. The output is
Base64 signed BCS and the transaction hash. Rotated keys, token and
contract builders, sponsorship and multisig are not implemented.
Use the separate `AptosSlhDsa128sTransfer` for AIP-137 SLH-DSA-SHA2-128s
original SingleKey accounts, with a dedicated 48-byte seed, or explicit
English mnemonic recovery through `AptosSlhDsa128sKeyMaterial`.
See the [AIP-137 guide](docs/aptos-slh-dsa-128s.md) for the network flag,
recovery format and limits; no transaction is submitted.

`SuiTransfer` builds a native SUI transfer from an explicit gas coin. Supply
the exact object ID, version and digest, amount in mist, gas price/budget and
expiry epoch. It returns the transaction bytes and flag-prefixed signature in
base64, and the transaction digest separately. Select `signEd25519`, or
explicitly derive an ML-DSA-65 address with `SuiAddressCreator` and use
`signMldsa65` with its own dedicated raw seed. The latter is Sui-specific; do
not reuse an Ed25519 seed for ML-DSA. Confirm network support and the gas
object and epoch with a separate trusted node client before signing. Neither
path fetches chain state, sponsors or broadcasts a transaction. Use
`SuiMldsa65KeyMaterial` for explicit ML-DSA-65 mnemonic recovery. Aptos and
Sui Ed25519 remain raw-key APIs here. See the [recovery guide](docs/mldsa65-recovery.md).
No new keystore integration is provided.

### Native TON in the optional module

The separate `io.github.runlaideng:tokencore-ton` artifact requires **Java
11+**; the core jar does not depend on it. `TonV4R2Transfer` derives and signs
for an already active basechain Wallet V4R2. Supply the network, the wallet
ID, sender and recipient, amount in nanotons, positive seqno, explicit Unix
expiry, and an intentional bounce setting. The result is a signed base64
bag of cells and a normalized **message** hash, not an executed transaction
ID. Confirm the wallet state and expiry with an independent trusted client.
Raw addresses do not encode a network; never reuse a wallet ID and key
across networks. The V4R2 helper does not implement deployment, Jettons, or RPC.
The same optional module has a separate V5R1 helper described above.

### Stellar and NEAR offline payments

`StellarPayment` builds a single classic native XLM payment between standard
G-addresses; select the public network or testnet, the positive amount in
stroops, exact sequence number for the new transaction, fee, an expiry in
Unix seconds, and optional memo ID. The signed envelope and network-bound
transaction hash match the Stellar SDK. It does not create a recipient
account or build Soroban operations. Use the explicit
`StellarPayment.issuedAsset(...)` entry point for a classic credit payment
between two non-issuer holders, and `StellarTrustline` for an independently
reviewed positive limit. See [classic issued assets](docs/stellar-credit-assets.md). The opt-in
`nativeToMuxed` and `issuedAssetToMuxed` builders preserve the exact uint64
ID when paying a [reviewed M-address](docs/stellar-muxed-recipients.md).

`NearTransfer` builds one native NEAR V0 transfer for a named or native
Ed25519 implicit account. Supply the exact authorized public key, nonce,
recent block hash from the intended network and positive amount in yoctoNEAR.
For a separately provisioned **named** account with an enabled
[NEP-645](https://github.com/near/NEPs/blob/master/neps/nep-0645.md)
ML-DSA-65 access key, opt into `signMldsa65` with a dedicated seed and the
full public key, not its on-trie lookup hash. Confirm protocol activation and
the account's authorized key independently. Use `NearMldsa65KeyMaterial` to recover
an explicit NEP-649 seed from its original mnemonic and path. Neither key registration nor
RPC, tokens, delegated actions, gas-key/nonced V1 transfers or broadcast is
implemented. These checks verify bytes and signatures, not live settlement.

### Native ADA and native assets in the optional Cardano module

Use `io.github.runlaideng:tokencore-cardano` on **Java 11+**. The independent
`CardanoAdaPayment` API derives a Shelley enterprise address from a normal
32-byte Ed25519 key and builds a Conway native ADA payment with one witness.
Supply independently checked ADA-only UTXOs from one payment credential, the
reviewed recipient, amount and fee in lovelace, and expiry slot. Change returns
to the sender. This does not select inputs, look up UTXOs or fee/minimum-output
parameters, or broadcast. Mainnet and testnet address network IDs are checked;
testnet address bytes do not distinguish Preview and Preprod.

For existing Cardano native assets, use the separate typed
`CardanoAssetPayment` API. Supply the full authentic value of each selected
UTXO, review the recipient bundle (including ADA), and supply fresh network
min-UTXO cost, linear fee and size parameters. The signer preserves every
unspent native asset and all remaining ADA as sender change; it never silently
burns dust or another asset. Complete signed CBOR and transaction IDs match
independently generated CSL fixtures. See [native-asset guide](docs/cardano-native-assets.md)
for a minimal example and limits. No mint/burn, extended HD, staking, or Plutus
transaction builders are included.

### Native DOT on Polkadot Asset Hub

`PolkadotAssetHubTransfer` builds `Balances.transfer_keep_alive` with a
64-block mortal era, native DOT fees, and a single Ed25519 signature. The
caller supplies a recent finalized checkpoint, nonce, raw amount in planck,
tip and the independently confirmed runtime profile. The signer requires the
pinned Asset Hub genesis, spec/runtime version and RFC78 metadata digest; it
will not silently switch metadata checking off. See the [runtime profile](docs/polkadot-asset-hub-runtime.md)
before use. Relay chains, other parachains, sr25519 signing, custom calls,
alternative fee assets, XCM, account restoration and broadcasting are not
implemented by this entry point.

### XCM V5 DOT from Asset Hub to People

`PolkadotPeopleDotTeleport` signs one bounded native DOT teleport from Asset
Hub (1000) to People (1004). Both runtime profiles must match, and the caller
supplies a fresh source checkpoint and an independently reviewed remote
weight. The amount is gross, with destination fees taken from it. Before
signing, verify both chain states, the route, both execution outcomes and
costs separately; a destination failure can strand funds. No generic XCM
calls, other destinations, tokens, execution, or settlement tracking are
provided. See the [route evidence and safety boundaries](docs/polkadot-people-dot-teleport.md).

### Local encrypted wallets

Set `WalletManager.storage` to a dedicated, access-controlled directory, call
`WalletManager.scanWallets()`, then load or create an `Identity`. The library
stores wallet files in a `wallets` subdirectory. File updates stage beside the
destination and require atomic replacement; on POSIX filesystems new
keystores are readable and writable only by their owner. Back up keystores and
test restores on a copy before upgrading. Do not share a directory across
multiple processes, and never log mnemonics, passwords, or decrypted keys.

## Development and compatibility

```bash
./gradlew clean build generatePomFileForMavenPublication
./gradlew :test --rerun-tasks -PtestJavaHome=/path/to/jdk8
./gradlew :ton:test :cardano:test --rerun-tasks -PtestTonJavaHome=/path/to/jdk11 -PtestCardanoJavaHome=/path/to/jdk11
```

The wrapper is checksum-pinned, dependencies are locked, and CI builds on
JDK 21 and 25 with a dedicated Java 8 runtime regression. Tests cover local
keystore and derivation paths, independent Ethereum type-2 fixtures, chain
configuration consistency, and prepared TRON transactions. They do not
establish live-chain, exchange integration, production HSM or wallet recovery
certification. See [upgrade notes](docs/upgrade-2026-12.md) for compatibility
edges and remaining work.
