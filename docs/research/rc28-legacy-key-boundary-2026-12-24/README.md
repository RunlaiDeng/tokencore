# RC28 isolated candidate: reachability and legacy key boundary

2026-12-24 UTC. This is a uniquely versioned candidate on an isolation
branch, not a stable release or a change to master. Parent research:
`8452b38536acc7e9548513fbecb2efa6f830e009`. The original RC27 default
master `3188d29b8d3eeaa7f93685699a22ba66eedff1e3` and its official
artifact remain frozen. RC28's Maven coordinate is
`io.github.runlaideng:tokencore:3.0.0-rc.28` (correspondingly versioned
optional modules). Never publish different bytes under RC27.

## Actual private/public-operation reachability

| Surface | Real first-party path | Current handling / remaining scope |
|---|---|---|
| Six original legacy Bitcoin/Omni signing methods | Internally reconstructed software private keys, both WIF and HD inputs | Previous candidate moved the six ECDSA signing calls; this candidate also removes ordinary WIF `DumpedPrivateKey.getKey` and all `ECKey.fromPrivate` calls in BitcoinTransaction. Uses the maintained scalar directly, public-only bitcoinj ECKey for script/address encoding. Indexed HD root/child derivation is still legacy. |
| Bitcoin-family string/byte addresses, V3 WIF import, WIFValidator | Public AddressCreatorManager, V3Keystore, WIF validation | Migrated public point derivation and WIF validation. Raw modern 32-byte and shorter unsigned legacy scalar forms are supported; overlong, invalid hex or out-of-range scalar rejected. Network version, compressed/uncompressed P2PKH and nested compressed-only SegWit preserved. |
| EOSKey public-point derivation | EOSKeystore imported and derived key labels; legacy export | Migrated compressed public point and RIPEMD-160 to maintained provider, valid K1/WIF 128 length explicitly checked; no old private ECKey for this API. The unused package-private getECKey helper removed (no first-party use). |
| EOSSign, structured transfer/create | Former internal old signer and old EOS4J WIF bug | Previous cumulative EOS research replaced these with maintained canonical K1 signer and bounded structured DTO. Offline historical ABI and public fixtures only; see [structured evidence](../rc27-legacy-eos4j-structured-hardening-2026-12-24/). |
| Old EOSECDSASigner and MyHMacDSAKCalculator | No first-party instantiation/reference outside own declarations in audited Java source | Public caller-selected old Spongy implementations remain binary callable for compatibility, now explicitly deprecated/nonrecommended. They can still do old secret operations if selected by an external application; not certified or silenced. Prefer maintained EOSSign. Their custom DSAKCalculator/curve/API contract prevents invisible drop-in change. |
| EthereumSign.signAsRecoverable(byte[], ECKey) | No first-party internal caller; public API | Ordinary plain owned ECKey uses maintained signing, documented prior boundary. Subclasses, HD, external/locked/delegated paths preserve polymorphic signer behavior, may use legacy crypto or a non-exportable device. Do not generalize previous standard-key tests to delegated signers or export their private keys. |
| Identity and generic mnemonic/indexed HD | IdentityKeystore.createMasterPrivateKey and auth/encryption public derivation; WalletManager and V3MnemonicKeystore key-chain path; HDMnemonicKeystore receive/indexed address; EOSKeystore key-chain; BitcoinTransaction HD previous-output paths and Wallet export | Private legacy bitcoinj BIP32 derivation/identity point computations remain normal reachable operations. This is not equivalent to the specific old ECDSA nonce/inverse signature path but still needs modernization and compatibility review. Retained as documented legacy support; do not recommend for new production custody on these results alone. |
| EOS4J 1.0.1 | Only SignParam and Tx/TxAction/TxRequest DTO references now remain in first-party production source | Keep public API and pinned dependency for compatibility. Direct external calls to EOS4J OfflineSign/Ecc are outside the modern path; no claim of safety for them. |
| bitcoinj and SpongyCastle | Public types, BigInteger/key-path legacy classes; encoders and public recovery; remaining identity/HD and externally selected old implementations | Do not globally exclude, upgrade transitively without compatibility analysis or infer absence of vulnerability. Remaining first-party Spongy Hex import is also used for conversion (not a private ECDSA signer). Audit scope is not timing/custody certification. |

The precise security boundary for the previously identified old ECDSA
implementation is described in the [dependency and Bitcoin signing review](../rc27-legacy-btc-signing-hardening-2026-12-23/).
The old public-point source was additionally checked for correctness:
the actual bitcoinj 0.14.7 ECKey private constructor rejects valid scalar 1
as well as zero, but that rejection is not a complete domain check.
Normal address import and WIF validation consequently failed for a valid
SEC 1 endpoint. The new bridge validates the SEC1 domain and never reduces
malformed values modulo n. This is a concrete correctness/safety boundary
fix, not an allegation that every operation in the older provider shares
the previously studied ECDSA issue.

## Actual fixed synthetic evidence

The independent vector generator uses the lockfile-pinned
`@bitauth/libauth@3.0.0` from interop/bch and the previously integrity-verified
`@wharfkit/antelope@4.0.2`. See the [Bitcoin reference key I/O](https://github.com/bitcoin/bitcoin/blob/master/src/key_io.cpp),
[Bitcoin key-domain implementation](https://github.com/bitcoin/bitcoin/blob/master/src/key.cpp),
[BIP13](https://github.com/bitcoin/bips/blob/master/bip-0013.mediawiki),
[BIP141](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki),
and [WharfKit](https://github.com/wharfkit/antelope). The six case rows cover
synthetic scalar 1, 7, n−1 on Bitcoin mainnet/testnet *address formats only*,
compressed/uncompressed WIF, P2PKH, nested P2SH-P2WPKH and EOS legacy
K1 labels. No account lookup or funds were touched. These public scalars are
already known; **never use them as real keys**.

- Actual frozen RC27 JAR `a0dcb23f6d8327512cf37037fe34b733d32c83fc74e8b67599d8b21f39b8b783`:
  20/60 legal fixture endpoint calls failed with IllegalArgumentException,
  specifically the two networks' scalar-one cases. Other 40 preserved.
  [Frozen evidence](before-frozen-key-address.json).
- Actual isolated RC28 local core JAR SHA-256
  `a46dad37cceb428b4b5b0c777a3235c5ee35f20f574bed95e27f4d80bde2b28a`:
  60/60 values match independent expected address/WIFs, 40/40 previous
  valid outcomes remain byte-identical. [Local packaged evidence](after-rc28-key-address.json).
- Fixed, deliberately nonexistent testnet-format outpoint with a public
  synthetic scalar 1 and actual in-memory encrypted V3 WIF import: one
  P2PKH request through the old public transaction method. Independent
  Libauth decoded the request, verified the fabricated input, outputs
  (4,000 and 17,500 satoshis), modeled fee (500), correct previous script,
  canonical low-S signature and txid. This [local synthetic proof](synthetic-payment-verification.json)
  does not mean the input, recipient or transaction is real, funded, sent or
  settled. Existing seven immutable legacy signed-transaction golden rows
  also retain exact signed bytes and txids/wtxids.
- The former explicit scalar-one rejection unit test is replaced with
  an independent expected valid output and invalid group-order rejection;
  this intentional compatibility boundary is now explicit, not a hidden
  test deletion. New tests cover the old legal short raw scalar domain,
  strict malformed WIF checksum/network/compression, invalid group order,
  real synthetic V3 WIF import, and independent fixture results.
- Final initial local Java 21 locked build: **313/313** (288 core,
  9 Bitcoin, 8 Cardano, 8 TON), zero failed/skipped; four-module
  Maven-layout ZIP built. Local ZIP SHA-256
  `360da5e3286d26babf059928b5feb43e5b4418375fee04a6f03f2e8559d8bda3`.
  The independent local Maven POM-only and Gradle module-metadata core consumers
  both passed actual packaged execution, including 6 address rows and five
  structured EOS public DTO requests in addition to prior BCH, CW20 and public
  linkage checks. Both consumed the same extracted verified archive. The
  release-layout gate also passed all 6 positive/negative checks. Other minimum
  JDKs and all-four-module consumer handling remain for official CI. The
  build from this local path is not the official branch artifact; no release
  performed.

The test-only drivers compile against an actual Maven core JAR and locked
external dependencies, not producer class files. Reproduction: restore
the pinned Libauth and WharfKit packages in an isolated workspace using
the prior integrity records; create bitauth/ and wharfkit/ relative links
to their package scopes in the workspace. Run
`generate-address-vectors.mjs` with an output file, compare it to
`src/test/resources/bitcoin/legacy-key-address-vectors.json`. Compile
`LegacyAddressInteropDriver.java` against the target JAR and run with
the vectors, or with the optional argument `synthetic-payment`; use
`verify-synthetic-payment.mjs` on those vectors and its payment JSON.
This is local only. Do not send any generated bytes to a public node.

## Release and migration gates

The new coordinates allow an isolated official CI run with Java 21/25,
minimum Java 8/11 runtimes and independent Maven POM/module consumers.
The core consumer now calls normal legacy public BTC/EOS address and
structured EOS paths using synthetic fixtures from the actual artifact,
not merely class linkage. This is not Java Wallet acceptance; that backend
must explicitly pin the successful RC28 ZIP/source digest and pass its
own joint migration tests before a stable release is considered.
Historical RC27 artifacts must remain frozen.

The remaining private HD/identity migration must preserve BIP32 hardened
and nonhardened derivation, parent fingerprints, depth/chain codes,
xpub/xprv network versions, stored encrypted backup format and identifiers,
wallet lookup/discovery and existing derivation choices across supported
chains and old encodings. Use independent BIP32 vectors and cross-version
keystore/identity restoration including min runtimes; no blind artifact
replacement. The direct old Spongy and externally chosen EOS4J APIs need
a documented breaking migration or opt-in external provider policy before
removed. The public ECKey delegated path cannot be force-converted to raw
private-key extraction. No independent custody audit or live network
acceptance was performed, and no stable release is recommended based on
these test results.
