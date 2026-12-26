# Chain capability matrix (3.0 candidate)

This is an offline wallet core, not an equivalent of a consumer wallet or
hosted wallet API. [OKX's wallet API matrix](https://web3.okx.com/ro/onchainos/dev-docs/wallet/supported-networks)
is a useful comparison of families; it does not make listed networks supported
here. `ChainCapabilities.describe(chainType)` reports local API coverage.
Registering an EVM or UTXO chain does not validate that chain's operational rules.

| Protocol family | Address / keys | Native transfer | Tokens and other messages | RPC and indexing |
|---|---|---|---|---|
| EVM, built-in Ethereum and explicit compatible networks | EVM address and BIP32/BIP44; key import tested on Ethereum | Protected legacy EIP-155 with positive uint64 IDs; EIP-1559 with access lists, offline | EIP-712 and ERC-20 transfer builder; no automatic token discovery or balance | Not implemented |
| XDC address format | [Explicit `xdc` and `0x` public address codec](xdc-address-format.md) | No XDC-specific signing or transaction support added | No inference of chain or checksum validity from the address | Not implemented |
| Bitcoin | Legacy Base58, nested SegWit, mnemonic, native P2WPKH and [BIP173/BIP350 public address format](bitcoin-witness-addresses.md) | Legacy signer retained; BIP143 native P2WPKH requires reviewed UTXOs, independently tested | No core P2WSH/Taproot signing, PSBT or inscriptions | Not implemented |
| Bitcoin Taproot (optional Java 11+; Linux x86-64 tested) | BIP86 output from an explicit reviewed x-only internal key | Offline, independently reviewed one-to-four-input same-key PSBTv0 key path, default sighash; output must be P2TR/P2WPKH | No script path, general PSBT, multiple keys or automatic fee selection | Not implemented |
| Bitcoin Cash | Explicit, checksum-checked P2PKH20/P2SH20/P2SH32 CashAddress; legacy wallet IDs retained | [Native BCH compressed P2PKH input payment](bitcoin-cash-native.md) using FORKID+UTXOS, checked by independent BCH VM | CashTokens, SLP, script spending, HD signing and source discovery not implemented; legacy Bitcoin signer rejects BCH | Not implemented |
| Litecoin, Dogecoin, Dash, BSV and registered bitcoin-style adapters | Address and key derivation parameters; family fixtures, not per-network sign-off | Existing adapters; transaction/sighash rules require each network's own fixtures before certification | No automatic compatibility for forks or tokens | Not implemented |
| TRON | Address and legacy key/HD paths | Prepared transaction signing offline; older TRX flow requires node preparation | Older TRC-10 and TRC-20 flow is node-assisted | No broadcasting or indexing API in this module |
| Filecoin | Protocol-1 `f1/t1` addresses; encrypted key storage; existing HD path | Canonical v0 secp256k1 source to f1/f3 or explicit FEVM recipient; [InvokeEVM value payment](filecoin-recipients.md), independent CBOR/CID/RSV fixtures | EAM address conversion with explicit network and reserved-target rejection; no BLS/delegated sender, arbitrary actor/contract call or other methods | Not implemented |
| Solana | Base58, English BIP-39 with explicit hardened path, verified 64-byte CLI export import, encrypted 32-byte seed storage | Single-payer System Program transfer; legacy and v0 static-key wire fixtures | Checked SPL and limited Token-2022 for existing accounts; standalone ATA creation and atomic recipient ATA create + checked pay for the restricted profiles, including explicit epoch-quoted Token-2022 TransferFeeConfig; no hooks or mixed extensions, ALT, durable nonce or multisig | Not implemented |
| Cosmos SDK standard accounts | secp256k1, configurable Bech32 HRP; raw-key offline API | Native bank MsgSend and classic ICS-20 MsgTransfer / protobuf SIGN_MODE_DIRECT, independent CosmJS vectors | [Standard CW20 transfer](cosmos-cw20.md), reviewed 20/32-byte contract and 20-byte account recipient, no native attached funds; one IBC classic route with explicit timeout; no IBC v2, routing, relaying, generic CosmWasm, Ethermint or settlement | Not implemented |
| XRP Ledger | Ed25519 classic addresses; [X-address](xrp-x-address.md) codec checks main/test prefix and preserves tag 0 versus absent | Native XRP Payment with expiry and explicit classic or X-address destination; opt-in [signed NetworkID](xrp-network-id.md) with classic addresses only; independent xrpl.js vectors | No issued assets, ticket or multisig support | Not implemented |
| Aptos | Ed25519 or opt-in AIP-137 SLH-DSA-SHA2-128s original SingleKey address; explicit SLH-DSA mnemonic recovery | Native APT transfer, explicit sequence/gas/expiry, official SDK BCS, signature and hash fixtures | No rotated keys, token builders, sponsors or multisig | Not implemented |
| Sui | Ed25519 and opt-in ML-DSA-65 address; raw seeds and explicit ML-DSA-65 BIP-39 recovery | Native SUI gas-coin split/transfer, single signer and explicit expiry; official SDK BCS/digest/signature fixtures | No sponsored, multi-object, generic PTB, token or multisig builder | Not implemented |
| TON public address format | [TEP-2 raw and friendly addr_std, workchains 0 and -1](ton-public-address.md) | No additional signing | Preserves friendly flags on decode; no state or network validation | Not implemented |
| TON Wallet V4R2, optional Java 11 module | Basechain Ed25519, raw/friendly forms | Native TON single-payment external message to a deployed V4R2 wallet; SDK BOC and signature vectors | No first transaction, wallet deployment, plugins, Jetton, or NFT builder | Not implemented |
| TON Wallet V5R1, same optional module | Basechain Ed25519, explicitly distinct main/test client wallet IDs | Single signed native external message for a deployed wallet, verified with official SDK BOC and hash fixtures | Standard TEP-74 transfer request for an independently reviewed sender jetton wallet; no gasless, extensions, batches, deployment, or token discovery | Not implemented |
| Stellar | Ed25519 standard G-addresses; raw seed; explicit [M-address recipients](stellar-muxed-recipients.md) | Native XLM Payment with exact sequence, fee and expiry; optional memo ID on G-to-G only | Classic issued-asset payment to a G- or explicitly selected M-address and positive-limit ChangeTrust; explicit [unsponsored CreateAccount](stellar-account-creation.md) for a new G-address; no issuance/redemption, M-address sources or Soroban | Not implemented |
| NEAR | Native Ed25519 implicit and existing named account IDs; raw seeds and explicit NEP-649 ML-DSA-65 BIP-39 recovery | Native NEAR V0 transfer; Ed25519 or opt-in ML-DSA-65 on an authorized named account, near-api-js Borsh/signature fixtures | No NEP-141 tokens, Ethereum-style implicit accounts, V1 gas keys, delegated actions or key lifecycle | Not implemented |
| Cardano Conway, optional Java 11 module | Normal Ed25519 Shelley enterprise; key-backed Shelley base/enterprise address verification | Native ADA, one input payment credential, explicit UTXOs/fee/slot, CSL CBOR and witness fixture | [Native-asset bundle payment](cardano-native-assets.md), exact change, explicit min-UTXO/fee/size constraints; independent CSL vectors. No mint/burn, scripts, HD/extended keys, staking, selection or fee estimation | Not implemented |
| Polkadot Asset Hub | SS58 prefix 0 AccountId32; Ed25519 raw seed. Optional [SS58 AccountId32 public codec](ss58-accountid32.md) with explicit prefix. | Native DOT keep-alive signed V4, plus XCM V5 native DOT teleport signing Asset Hub → People only, both runtimes pinned | No sr25519, other XCM routes, relay chain, V5 extrinsics, tokens or other fee assets | Not implemented |
| EOS | Legacy EOS K1 key format; RC28 bounded scalar derivation, same historical key format | Maintained K1 digest signer and historical structured transfer/newaccount + uint32 RAM ABI, offline independent fixtures; current network not revalidated | Historical adapters only; legacy public EOS4J/Spongy and external provider/HD limits remain | Not implemented |

## 3.0 acceptance by protocol family

1. Maintain one standards-based EVM signer. When onboarding a network, verify
   chain ID, supported transaction formats, fee rules, and RPC separately;
   don't ship an automatically trusted catalog.
2. Complete Solana lifecycle in layers: explicit English mnemonic recovery
   matches the [Solana Cookbook](https://solana.com/developers/cookbook/wallets/restore-from-mnemonic)
   and [SLIP-0010](https://github.com/satoshilabs/slips/blob/master/slip-0010.md).
   The caller verifies the address and retains its backup; no account scanning
   or auto-discovery is performed. Checked token transfers support existing
   accounts, and standalone idempotent ATA instructions match the Rust SDK.
   Atomic recipient ATA create plus transfer is validated in local LiteSVM
   for classic SPL and Token-2022 plain and single-fee-extension profiles. Devnet fee
   and blockhash handling, confirmation and recovery remain open. Local
   runtime execution is not evidence of funds arriving on devnet.
3. Extend native families in separate candidates: Aptos and Sui native
   payments are present (distinct BCS, accounts and transaction formats);
   Cosmos SDK bank, reviewed CW20 transfer and classic IBC transfer signing are present;
   relaying, refunds and end-to-end confirmations remain open. XRP native payments
   support tags, other capabilities remain. TON V4R2 native and V5R1 offline
   native/TEP-74 requests are in an optional Java 11 module; richer wallets,
   extension actions and settlement verification remain open. Stellar and NEAR native
   payments are present; Stellar additionally supports [classic issued assets and positive trustlines](stellar-credit-assets.md).
   Cardano Conway supports the ADA-only API and a separate native-asset
   bundle payment API with explicit UTXOs, reviewed minimum ADA/fee/size
   constraints and independent CSL fixtures in a Java 11 module. Polkadot Asset Hub now has a pinned native DOT V4 Ed25519
   adapter and a single pinned XCM V5 DOT teleport signer to People; no relay chain, alternative signature or generic XCM. For each,
   use official or maintained audited libraries where possible, fixed vectors,
   malformed-input rejection, and explicit prepared/online boundaries.
4. Use a maintained standards implementation for each explicitly supported
   post-quantum path. Sui and NEAR have independently checked opt-in FIPS 204
   ML-DSA-65 signing. Sui uses its documented flag and address format; NEAR
   uses NEP-645 and requires a provisioned named account and an authorized key.
   Both have [explicit offline mnemonic recovery](mldsa65-recovery.md) with
   their respective documented hardened paths and independent fixtures.
   Aptos has a separate [AIP-137 FIPS 205 SLH-DSA-SHA2-128s path](aptos-slh-dsa-128s.md)
   for original SingleKey native transfers and explicit mnemonic recovery.
   [Public network observations](live-network-readonly.md) distinguish protocol-side
   activation from this library's transaction execution. ML-KEM key establishment
   is not included. Other chains' current signature algorithms are unchanged.

Before advertising a network in a backend, independently verify its key type,
account/recipient format, intent-to-wire mapping, tests for fees and failed
transactions, and (where the backend claims it) non-production RPC scans,
balances, broadcast and confirmation. Never automatically enable new
custody chains or sign an unreviewed payload.
