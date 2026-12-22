# Chain capability matrix (3.0 candidate)

This is an offline wallet core, not an equivalent of a consumer wallet or
hosted wallet API. [OKX's wallet API matrix](https://web3.okx.com/ro/onchainos/dev-docs/wallet/supported-networks)
is a useful comparison of families; it does not make listed networks supported
here. `ChainCapabilities.describe(chainType)` reports local API coverage.
Registering an EVM or UTXO chain does not validate that chain's operational rules.

| Protocol family | Address / keys | Native transfer | Tokens and other messages | RPC and indexing |
|---|---|---|---|---|
| EVM, built-in Ethereum and explicit compatible networks | EVM address and BIP32/BIP44; key import tested on Ethereum | Legacy and EIP-1559, including access lists, offline | EIP-712; contract calldata accepted, no automatic token discovery or balance | Not implemented |
| Bitcoin | Legacy Base58, nested SegWit, mnemonic, main/test parameters | Existing explicit UTXO signer, no fresh independent on-chain acceptance | No native SegWit, Taproot, PSBT or inscriptions | Not implemented |
| Litecoin, Dogecoin, Dash, BCH, BSV and registered bitcoin-style adapters | Address and key derivation parameters; family fixtures, not per-network sign-off | Existing adapters; transaction/sighash rules require each network's own fixtures before certification | No automatic compatibility for forks or tokens | Not implemented |
| TRON | Address and legacy key/HD paths | Prepared transaction signing offline; older TRX flow requires node preparation | Older TRC-10 and TRC-20 flow is node-assisted | No broadcasting or indexing API in this module |
| Filecoin | Protocol-1 `f1/t1` addresses; encrypted key storage; existing HD path | Canonical version-0 method-0 transfer; independent CBOR, CID and RSV signature vectors | No BLS/delegated/actor contract builder | Not implemented |
| Solana | Base58, 32-byte Ed25519 encrypted seed import | Single-payer System Program transfer; legacy and v0 static-key wire fixtures | No mnemonic/HD, SPL Token/Token-2022, address lookup tables, durable nonce or multisig | Not implemented |
| Cosmos SDK standard accounts | secp256k1, configurable Bech32 HRP; raw-key offline API | Native bank MsgSend / protobuf SIGN_MODE_DIRECT, independent CosmJS vectors | No IBC, Ethermint accounts, CosmWasm builder, or generic token flow | Not implemented |
| XRP Ledger | Ed25519 classic addresses; raw-seed offline API | Native XRP Payment with expiry and optional destination tag, independent xrpl.js vector | No X-address, issued assets, ticket or multisig support | Not implemented |
| EOS | Existing keys and account/permission adapter | Existing legacy signer, current chain not revalidated | Legacy adapters only | Not implemented |

## 3.0 acceptance by protocol family

1. Maintain one standards-based EVM signer. When onboarding a network, verify
   chain ID, supported transaction formats, fee rules, and RPC separately;
   don't ship an automatically trusted catalog.
2. Complete Solana lifecycle in layers: mnemonic compatibility and token
   instruction/account handling, then devnet build, fee/blockhash handling,
   confirmation and failure recovery. A byte-for-byte native transfer matches
   the SDK, but is not evidence of funds arriving on devnet.
3. Add native families in separate candidates: Sui and Aptos (distinct BCS,
   account and transaction semantics); Cosmos/IBC (Bech32, chain-bound
   protobuf signing; bank transfers present, IBC remains); XRP (native
   payments present, tags supported, other capabilities pending), Stellar and
   NEAR (distinct payment and account formats); TON (cells and network-specific wallet versions); Cardano and
   Polkadot (their native address/derivation and transaction formats). For each,
   use official or maintained audited libraries where possible, fixed vectors,
   malformed-input rejection, and explicit prepared/online boundaries.
4. Add optional post-quantum application features only through maintained
   standards implementations in a separate, measured scope. This build makes
   no claim of post-quantum chain signing. Ed25519 and secp256k1 continue to
   follow each chain's current rules.

Before advertising a network in a backend, independently verify its key type,
account/recipient format, intent-to-wire mapping, tests for fees and failed
transactions, and (where the backend claims it) non-production RPC scans,
balances, broadcast and confirmation. Never automatically enable new
custody chains or sign an unreviewed payload.
