# RC27 isolated research: two legacy EOS4J structured entry points

2026-12-24 UTC. **Not released or merged.** This is the cumulative research child of
`aec89229a9b4a69424efbb793ef0341a4c9414ba`. The official RC27 master remains
`3188d29b8d3eeaa7f93685699a22ba66eedff1e3`, and its actual published candidate
core JAR was not replaced (SHA-256
`a0dcb23f6d8327512cf37037fe34b733d32c83fc74e8b67599d8b21f39b8b783`).
The final **local isolated** research JAR SHA-256 was
`d5a82f8acccd6c6cadb45485d22606f2e3fdea644bc22b2ea7a9338792fb7034`.
This is not a new release coordinate and not a stable or production artifact.

## Observed original behavior

The official RC27 core JAR was exercised with both real public methods:
`EOSTransaction(SignParam,...).signTransaction(password,wallet)` and
`EOSCreateAccount(...).signTransaction(chainId,password,wallet)`.
Each passed a hex string of the decrypted scalar into EOS4J 1.0.1's WIF
decoder (verified actual dependency bytecode and its matching Maven source).
The five bounded, fixed public synthetic cases in `structured-antelope-inputs.json`
all threw `TokenException`; the same library's `OfflineSign` methods fed
the proper WIF encoded and signed those five cases successfully.
See the two original observations next to this file.

With the exact legacy SDK, JSON retains the full LIB in `ref_block_num`
while its signing bytes keep only the lower 16 bits. Two fixtures include
full LIB values > 65535; independent WharfKit rejects the unnormalized
header, but the original signatures recover/verify on the correctly
normalized header. The three-action ABI schema (transfer; newaccount;
buyrambytes) and all other old JSON fields match. Five direct legacy SDK
signatures were valid under independent recovery and verification.

Other old serializer limitations observed in exact source:
- the legacy public-key writer removed the EOS prefix and stripped four
  checksum bytes without verifying them;
- the old memo encoder treated UTF-16 code units as Unicode code points,
  making supplementary characters non-UTF-8;
- the old generic reflective serialization and asset default charset were
  not reliable specifications for these three fixed action layouts.

## Candidate scope and compatibility

The existing method signatures, public EOS4J `SignParam` type and dependency,
first-wallet-key selection, legacy `TxRequest`/transaction JSON envelope,
`compression:"none"`, empty transaction hash, action ordering, active
authorization, threshold-one same owner/active key and separate newaccount
then buyrambytes action are retained. The create method's extra explicit
chainId argument continues to be unused for compatibility with its
historical effective `SignParam.chainId` behavior.

A bounded explicit encoder uses the exact bytes placed in JSON action.data
for the signed transaction instead of signing a separate reflective map.
The modern maintained first-party K1 signer consumes the actual decrypted
32-byte scalar; no wrong hex-to-WIF conversion or EOS4J private signer call.
The new account's legacy EOS compressed key is validated independently,
including RIPEMD-160 checksum and valid compressed secp256k1 point. The
existing wallet public-key label is checked against the derived compressed
public point before signing, so mismatched records do not return a signature.
The temporary decrypted byte array is cleared. Existing public recovery,
keystore key-import/derivation and external old APIs are not replaced here.

Two intentional compatibility changes, both verified independently:
- TAPOS full uint32 input normalizes to lower 16 bits in **both** JSON and
  bytes. The older JSON `net_usage_words` property name is retained with
  zero; it represents the same binary zero as the standard field named
  `max_net_usage_words`. This is a legacy request DTO, **not** a claim of
  direct compatibility with every current RPC endpoint.
- Standard deterministic, canonical K1 signatures verified by the current
  SDK may differ from old deterministic signatures. All five changed;
  all five old direct SDK signatures separately verify on the same digest.

Validation rejects out-of-range full LIB/prefix/expiration/RAM, nonhex
chain ID, invalid name characters, truncated name input, alias self-transfer,
invalid/nonpositive/out-of-range asset, unsupported asset formats, malformed
EOS public keys, wrong checksum, wrong key label and overlong memo. This
legacy helper supports a conventional positive-integer/fractional asset,
1–7 uppercase symbol letters, up to 18 decimal places, and BMP UTF-8 memo
up to 256 bytes. Supplementary Unicode and isolated surrogates are explicitly
rejected rather than recoded as illegal CESU-8, and modern key formats or
arbitrary authorities are not silently accepted. Input validation rejects
bad data before decrypting where possible. There was no change to arbitrary
raw or multisign wrapper APIs in this round.

## Independent evidence and reproduction

Sources:
- exact Maven dependency [EOS4J 1.0.1](https://repo.maven.apache.org/maven2/io/github/qyvlik/io.eblock.eos-eos4j/1.0.1/)
  binary SHA-256 `4da0456d61c780d039b4bdfb6a68a94483e1c77b8d8870d27cea86652f26887e`;
  source JAR checksum SHA-1 `698d6d80774cf21cd8a0c72e570c695b45c2565d` checked
  against Maven's provided checksum.
- Antelope [transaction protocol](https://github.com/AntelopeIO/docs/blob/main/docs/04_protocol/02_transactions_protocol.md)
  and [native authorities and newaccount](https://github.com/AntelopeIO/reference-contracts/blob/main/contracts/eosio.system/include/eosio.system/native.hpp).
- Antelope [reference transfer contract](https://github.com/AntelopeIO/reference-contracts/blob/main/contracts/eosio.token/src/eosio.token.cpp)
  and historical official EOSIO [buyrambytes implementation](https://github.com/EOSIO/eosio.contracts/blob/master/contracts/eosio.system/src/delegate_bandwidth.cpp)
  plus [historical governance ABI](https://github.com/EOS-Mainnet/governance/blob/master/eosio.system/eosio.system.abi)
  explicitly use uint32 bytes.
- Independent `@wharfkit/antelope@4.0.2`, with actual checksummed npm registry
  tarballs and transitive dependency integrity documented in the previous
  [K1 research](../rc27-legacy-antelope-signing-hardening-2026-12-24/).
  The oracle uses typed ABI structures from those sources (not TokenCore
  encoded data), standard transaction coding, signing and signature recovery.

Place `verify-structured-oracle.mjs` in an isolated Node workspace containing
the previously integrity-verified exact SDK installation, then invoke it with
three paths: the synthetic inputs JSON from src/test/resources/eos, the archived
before-old-sdk.json, and a new expected JSON. The verifier checks all unsigned
action data, JSON fields except the intentional TAPOS normalization,
full signing bytes/digest and old signature recovery, producing
`structured-antelope-wharfkit-4.0.2.json`.
The separate public-wrapper driver compiles against an actual target JAR and
locked external classpath (not project class files); its wrapper mode is
the supported public Java entry point, old-sdk mode provides the exact legacy
library baseline using synthetic WIF. Archived after-candidate-wrapper.json
contains observed full matching requests and cleared temporary arrays.
All fixture chain IDs are fabricated and keys are fixed public synthetic
test constants; there is no network or actual asset.

### Actual results

- Frozen official RC27 JAR: 5/5 methods rejected the valid synthetic wallet
  input. Old correct-WIF EOS4J dependency: 5/5 structured requests.
- Independent WharfKit: 5/5 canonical action/transaction data and digests;
  5/5 old direct signatures recover/verify, 2/2 high full-LIB rejected by
  standard SDK until low16 normalization, 5/5 deterministic signature changes.
- Actual final isolated candidate JAR with frozen external dependencies:
  5/5 complete public return values matched golden standard; all five
  temporary decrypted arrays cleared and no hash semantic change.
- Real in-memory encrypted synthetic EOSKeystore import and both structured
  public methods matched independent test fixtures. No mocked encryption on
  that test. Invalid and mismatched synthetic key-label rejection tested.
- Java 21.0.8 with checksum-pinned Gradle 9.9.4, locked offline:
  284 core + 9 Bitcoin + 8 Cardano + 8 TON = **309/309**, 0 failures,
  0 errors, 0 skipped. Final changed core reran; the other three unchanged
  suites reused successful immediately preceding local full-run outputs.
  All five new structured regression methods passed.
- Inspected actual candidate bytecode: the two methods invoke
  LegacyEosStructuredSigner (not EOS4J OfflineSign).
  No official CI evaluation of the research branch, no real node or HSM,
  no actual broadcast, no settlement, no funds, no exploitation or side
  channel timing tests.

## Remaining release gates

EOS4J remains a public API/dependency until a separately versioned migration;
callers of its own `OfflineSign/Ecc` still use the old implementation.
Previously identified public Spongy EOSECDSASigner/MyHMacDSAKCalculator,
legacy derivation and delegated Ethereum paths remain explicitly outside
the cumulative corrections; no dependency removal or complete cryptographic
security claim. This scope only handles the historical uint32 buyrambytes and
single-authority ABI, not all Antelope chains or current live ABI variations.
The pre-existing default master/RC27 artifact must stay unchanged. Before a new
coordinated release candidate, review cumulative compatibility changes,
verify Java 8, 11, 21 and 25, all applicable official CI and actual consumer
artifacts, agree a new unambiguous artifact version and independently review
residual private-key call paths. Do not market these local vectors as payments.
