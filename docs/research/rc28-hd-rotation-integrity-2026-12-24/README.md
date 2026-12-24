# RC28 research only: mnemonic password-rotation/receive integrity

2026-12-24 UTC; base commit
`06c7c1dac79ebba4e6744df30044bf32e8bddef1`, official RC28 CI
[51475932704](https://github.com/RunlaiDeng/tokencore/actions/runs/51475932704),
official core JAR SHA256
`a46dad37cceb428b4b5b0c777a3235c5ee35f20f574bed95e27f4d80bde2b28a`.
**RC28 release candidate and default master are frozen.** This research
branch does not change a version, publish an artifact or release, or merge
anything. Local isolated test JAR produced by replacing only the two
compiled classes in a disposable copy of the verified RC28 JAR:
SHA256 `2d6fa01f28b6301664aa58559daf053d903b5e54319b05b9c017d997da7518d5`.
It is not an RC28 distribution/coordinate and must never replace the
official JAR. The existing official RC28 JAR still contains the reproduced
integrity defects. Downstream Java Wallet candidate validation does not
authorize deploying that candidate; hold deployment until a distinct fully
verified future package resolves the issue.

## Standard derivation evidence, not presumed vulnerability

Audit used the existing locked Libauth 3.0.0 BIP39/BIP32 implementation,
the already integrity-verified WharfKit 4.0.2 for legacy EOS public
key formatting and Noble hashes for EVM address calculation.
Sources: [BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki),
[BIP39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki),
[BIP44](https://github.com/bitcoin/bips/blob/master/bip-0044.mediawiki),
[BIP49](https://github.com/bitcoin/bips/blob/master/bip-0049.mediawiki),
[Libauth](https://github.com/bitauth/libauth) and
[WharfKit](https://github.com/wharfkit/antelope).
No package download or runtime dependency change was needed.

The test data is a known public BIP39 fixture (the standard repeated
"abandon … about" test mnemonic, empty passphrase), **never an actual
wallet key**. No network/account lookup, funds, broadcast, exploit,
private user data or timing measurement is involved.
Independent inputs/expected outputs are retained in
`src/test/resources/legacy-hd/independent-vectors.json`, generated
by `generate-hd-vectors.mjs`.

Actual official RC28 JAR and the patched research JAR both matched 12
normal case groups:

* Four Bitcoin BIP44/BIP49 account groups, mainnet/testnet address
  formats, xpub/xprv (including serialization metadata), three
  nonhardened receive indexes 0/1/7, and the numerically identical
  first exported scalar (the existing legacy export's formatting is not
  changed).
* Three normal mnemonic V3 chain paths (Ethereum, TRON and Filecoin),
  with independently derived exact raw scalars; EVM address independently
  compared as well. This is a derivation check, not a new TRON/Filecoin
  edge-network payment acceptance.
* Three EOS compound path entries, independently derived raw scalar,
  historical path and legacy EOS K1 label.
* Two historical Identity metadata network modes: exact root xprv,
  identifier, IPFS identity and backup mnemonic. Testnet metadata still
  keeps the historical mainnet BIP32 serialization header when the
  chain type is null and changes the network-specific identity salt.
  These legacy identifiers are not silently corrected or migrated.

All seven HD/V3 direct password rotations tested retain their previous
address, ID and authenticated key; both real WalletManager file-based
normal rotations also preserved the same ID/path, address and key,
changed only the password-protected record and rejected the wrong
password without touching the file. Only isolated synthetic files were
created; those files themselves are not published. The fixture paths
cover hardened account derivation and public nonhardened receive
derivation and do not constitute exhaustive cross-version migration
acceptance. This audit does not show that the underlying old BIP32
private implementation has a specific exploitable vulnerability.

## Concrete integrity failures observed using the actual official JAR

1. An accidentally inconsistent but syntactically valid mnemonic path in a
   synthetic HD wallet, and separately a mnemonic V3 wallet, was accepted
   by the normal public `WalletManager.changePassword` flow. That flow
   rebuilt from the secondary encrypted mnemonic/path and wrote back
   a different authenticated primary xprv/scalar and a different wallet
   address. Both original synthetic files were actually overwritten.
   A password change must not be a recovery/migration.
2. A synthetic HD xpub record pointing to a different valid account (same
   public test seed) returned that unrelated account's independently
   derived initial address through the ordinary passwordless
   `Wallet.newReceiveAddress(0)` despite the stored initial address
   remaining that of the original account.
3. Changing the password with the contradictory xpub silently reconstructed
   and rewrote it instead of stopping.

These are accidental record-consistency checks with fixed public data, no
attack technique or real-wallet manipulation. The before/after records
contain only result facts, not private records:
[official RC28 observation](rc28-before-hd-audit.json) and
[isolated candidate observation](candidate-after-hd-audit.json).

## Narrow candidate repair

* Authenticate and retain the original primary key bytes before attempting
  mnemonic password rotation. Reconstruct using the existing derivation
  and password formats on a metadata copy; require byte equality against
  the original authenticated key and exact original address. In HD also
  require the reconstructed account xpub to equal the stored xpub.
  Otherwise raise the existing keystore-invalid exception before a
  replacement file can be returned to the caller. Do not silently rewrite
  contradictory fields. The original file, password, key, address and ID
  stay as they were; temporary decrypted arrays are cleared.
* For passwordless HD receiving, require a public extended key, derive its
  index-zero external address and compare with the stored initial address
  before deriving any requested nonhardened index. This is a public
  consistency check, **not** proof against simultaneous inconsistent
  replacement of both stored address and xpub. A genuinely authenticated
  account verification still requires matching the authenticated primary
  xprv. Invalid/negative indexes are not treated as hardened derivation.
* This is not a new HD/BIP32 algorithm, is not a format migration and does
  not alter Identity or external/HSM derivation. Metadata that cannot be
  reconciled is explicitly rejected, not automatically fixed or upgraded.
  The password rotation remains the historical same-address re-encryption
  for normal fixtures and password errors retain the existing exception
  contract.

All four previously accepted contradictory cases are now rejected in the
actual isolated candidate. Both synthetic persisted path mismatches had
byte-identical original file, address and key; old password remained valid
and new password did not unlock the unchanged record. The same targeted
JUnit test is red on the frozen actual RC28 package (1 failure for
`hdPathMismatch`) and green on the patched package (1/1), including all
12 normal groups and 2 persisted successful rotations. Both use locked
existing runtime and JUnit 5.14.5 dependencies and Java 21 with Java 8
bytecode compatibility. This is a narrow packaged red/green check; no
full regression or new official CI run was performed to preserve shared
disk resources. Do not report the full patched suite as green.

Reproduction: in an isolated workspace provide the integrity-pinned
Libauth, WharfKit and Noble package scopes as relative bitauth/,
wharfkit/ and noble/ directories. Run the generator with an output path
and compare the committed fixture. Run `HdBoundaryDriver` against the
actual official RC28 JAR or the locally compiled two-class research
candidate, with the vector file and a new private synthetic test directory.
The repository JUnit test invokes this driver with a temporary directory
and requires the safe result. Never direct the driver at a user's
existing wallets.

## Deliberately unresolved legacy boundaries

* BitcoinJ BIP32/BIP39 paths remain actively reachable for mnemonic
  import, display of xpub/xprv, HD receive and derived signing keys.
  A future provider/HD migration requires full independent BIP32 vectors
  (including leading-zero and depth/index boundaries), archived encrypted
  wallet format recovery, path validation semantics, fingerprint/network
  metadata and cross-JDK/old-version backup roundtrips. Old dependency
  presence alone is not proof of an actual signing or side-channel flaw.
* Historical identity encryption material is a legacy local record
  field used by passwordless Identity encryption/decryption APIs.
  It is not a password-protected spending-key replacement; secure use
  depends on protection of the local identity file. Changing that contract
  requires a separately versioned migration; no actual user identity
  record was accessed.
* HD `getEncryptXPub` explicitly uses public fixed legacy key/IV
  constants. That representation is obfuscation/format compatibility,
  not confidentiality for privacy-sensitive public account keys. Do not
  recommend it as encryption for an untrusted service or fix it by
  silently changing historical interfaces.
* The historic BIP44 parsing grammar accepts some redundant separators
  and root tokens. Strict path input policy for new imports can be
  considered separately from restoring existing stored textual paths.
* The EOS mnemonic constructor still uses legacy derivation, and EOSKeystore
  does not implement password rotation (returns null); this research does
  not retrofit new password semantics into that API.
* Before future promoted packaging, require review of these compatibility
  gates, new unique version and complete cross-JDK official CI and
  consumer acceptance. No new package was staged here.
