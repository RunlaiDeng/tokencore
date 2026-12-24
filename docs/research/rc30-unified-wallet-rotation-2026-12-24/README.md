# Unified legacy wallet password-rotation integrity (2026-12-24)

Scope: build on frozen RC29 source
`c4595f3c9cb16787715939ca4b97acc4d214204c` and separately version
the resulting research candidate `3.0.0-rc.30`. Do not overwrite earlier
artifacts or publish a stable release based on this record. All keys,
mnemonics, passwords and files used below are deliberately public synthetic
test fixtures; no production account, wallet, funds, signature, payment or
broadcast is involved in these rotation checks.

## Reproduced RC29 residuals

The actual official RC29 core JAR (SHA256
`e3c099c2651859bec285c056b897003b87fc1731172d0fa86e734330b03b3af8`)
reloaded and normally rotated public raw ETH/TRON/FILECOIN/BTC/SOLANA fixtures.
However, when two separate raw V3 records owned the same public address,
the manager could select the other record by address, leaving the desired
password unchanged while overwriting the other ID. A raw V3 with a different
stored Ethereum address could also be re-keyed to its privately derived
address on rotation. The current EOS storage returned null from its
password-change method (manager NPE); legacy EOS inherited an incompatible
raw constructor. Both remained unimplemented. These are synthetic,
reproduced behavior differences, not a claim of an incident affecting
real users. RC29 is therefore not a fully accepted candidate.

## Contract

- Built-in raw V3 (known versions 1/3), V3Mnemonic and HDMnemonic rotate the
  same authenticated primary bytes. Validate the existing account, including
  HD xpub and mnemonic/path consistency. Keep the original ID, exact legal
  stored address, version and known metadata; never automatically repair,
  merge, recover, reinterpret or migrate a contradictory wallet. Raw V3
  preserves the old WIF versus raw-key distinction. Explicit testnet metadata
  is not accepted for the five legacy UTXO parameter classes which implement
  only mainnet. Version 1 already uses the existing Crypto reader; rotation
  refreshes its supported encrypted envelope without upgrading its version.
- Legal uniform-case or valid ERC-55 EVM addresses may retain their optional
  hex prefix/case; TRON retains an equivalent 41-prefixed hex or valid
  Base58Check address; Filecoin's historical padded f1 display and canonical
  f1 are recognized. A t1 spelling must have explicit TESTNET metadata.
  Historical f1 on testnet is retained because the constructor generated it.
  These spellings are checked against the original primary before writing.
  Other named formats are compared exactly, not automatically normalized.
- The persisted record must still match the loaded original under its own
  ID filename. Missing, misnamed, stale, conflicting or unfamiliar records
  fail closed; a separate same-address original remains untouched. The
  recognized primary and auxiliary credential fields are re-encrypted; the
  exact original plaintext mnemonic bytes are retained. The old password
  cannot decrypt the new envelopes. Known noncredential metadata, including
  legacy property casing, remains as originally stored. An existing
  password hint remains unchanged (the interface has no new-hint argument).
  Unknown extensions and ambiguous duplicate property spellings in the known
  schema are rejected rather than silently leave unidentified credentials.
  The writer continues to stage and atomically replace the original file,
  with a stale-record check immediately before writing. It is not a
  multiprocess lock or arbitrary wallet-file migration facility.
- The current imported/mnemonic EOS stores and the deprecated legacy EOS
  store now return a clear unsupported password-rotation error; none is
  presented as newly supported. Identity records do not implement this
  wallet rotation API. An external custom IMTKeystore still owns its virtual
  method, with manager ID/address/original-file checks, not private-key export
  or a claim of verified HSM/delegated credential rotation. There is no new
  signing, chain activation, recovery or private HD provider implementation.

## Local acceptance

The new core suite has 12 focused JUnit cases. In addition to failed-path
tests (wrong password, inconsistent addresses and metadata, two same-address
IDs, swapped/missing or stale files, unknown credential extensions, and
explicit EOS rejection), the suite checks:

- 28 public raw fixtures (ETH/TRON/FILECOIN/SOLANA and all six existing UTXO
  families; BTC main/test and compressed/uncompressed/nested variants;
  synthetic v1 PBKDF2/SCRYPT and recognized legacy address spellings).
  Tests exercise both direct and file-manager entry points. The independent
  generator uses stdlib hash/Base58Check/Blake2b and the public SEC2
  generator point, known EVM address and RFC8032 Ed25519 public key. The
  existing independent derivation fixtures are not reconstructed from
  the implementation.
- 19 actually constructible direct legacy V3Mnemonic families, including
  configured EVM/UTXO adapters, and six existing HD UTXO types. This confirms
  old derived key/address retention, not new standardized chain-native
  mnemonic derivation or payment support for those families.
- Preserve exact auxiliary mnemonic plaintext including historical
  whitespace, primary bytes, ID, known JSON fields and version; old
  password no longer authenticates the newly encrypted wallet.
- Exercise a synthetic virtual custom-rotation object without calling its
  decrypt method; this does not establish the security of external signers.

The public-vector script also supports `--historical-wif` using the existing
independent scalar-seven point for old-packaged WIF generation; the official
RC27 bitcoinj adapter rejects the scalar-one construction, so it would be
incorrect to claim that artifact generated scalar-one legacy files. These old
package fixtures are generated and encrypted by those actual historical JARs,
not downloaded user wallets. Synthetic version/spelling variants are labeled
as such.

### Observed artifact and cross-version results

JDK 21, Gradle 9.9.4, locked offline `test releaseBundle` completed:
304 core, 9 Bitcoin, 8 Cardano and 8 TON tests (329/329, 0 failure,
error or skip). Extracted local Maven archive SHA256
`3ce349b992b8298c7ada4f40ade1ea32954e8f9a1447935283490cee0496de7e`;
core JAR SHA256
`d3349e469256549b8acf0cc591df58266b28e271a046a42b84901f575d83f2da`
matched the producer JAR exactly.

Three actual previously frozen official core packages created genuine
synthetic historical backup files, using their own constructors and
encryption, then the extracted RC30 JAR independently scanned, changed
password and rescanned every file. Each package produced 28 raw + 7
HD/V3Mnemonic records; all 105/105 were retained with original ID/key/address
and correct old/new password behavior, including wrong-password file
preservation. Raw records additionally retain exact known JSON metadata and
version; the mnemonic driver checks public independent path/address and
original mnemonic/xpub. Older generated v1/address-spelling test variants
are synthetic compatibility fixtures, not a collection of all historical
possible third-party formats.

| Creator artifact | Core SHA256 | Actual RC30 verification |
|---|---|---|
| RC27 | `a0dcb23f6d8327512cf37037fe34b733d32c83fc74e8b67599d8b21f39b8b783` | 28 raw + 7 mnemonic |
| RC28 | `a46dad37cceb428b4b5b0c777a3235c5ee35f20f574bed95e27f4d80bde2b28a` | 28 raw + 7 mnemonic |
| RC29 | `e3c099c2651859bec285c056b897003b87fc1731172d0fa86e734330b03b3af8` | 28 raw + 7 mnemonic |

Reproducible public-fixture drivers:
`RawHistoricalRotationDriver create|verify VECTOR_FILE SCRATCH_DIR`
and `HistoricalBackupDriver create|verify HD_VECTOR_FILE SCRATCH_DIR`.
Run with creator or candidate JAR plus its pinned runtime dependencies
and compiled test driver only. `RawHistoricalRotationDriver` uses the
checked-in public vectors; from the source root, regenerate the alternate
old-compatible WIF set with
`python3 src/test/resources/wallet-rotation/make-public-vectors.py --historical-wif`.
Do not point these drivers at existing wallet data.

Official CI, actual independently downloaded candidate hashes, and combined
four-module and downstream backend acceptance are separate gates. This
record does not state that a release or deployment has occurred.

Independent core consumption of the actual extracted Maven archive passed
both POM-only and Gradle module metadata resolution. The separate Java
consumer checked five representative raw families (including legacy address
spellings/version, original record ID and contradictory account rejection),
explicit EOS unsupported behavior and the earlier mnemonic/HD and protocol
fixture gates. Six archive staging/layout checks also passed locally.
Optional-module combined consumption and cross-JDK runtime checks are
reserved for full official CI; no stable release is inferred.
