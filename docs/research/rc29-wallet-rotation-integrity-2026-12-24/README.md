# RC29 isolated research candidate: exact-ID mnemonic wallet rotation

2026-12-24 UTC. Source is the previously reviewed HD integrity research
`d3c82555c77f0723f7637f40ac051085c013df5e`, which corrected four
reproduced path/xpub integrity failures in the frozen official
RC28 `06c7c1dac79ebba4e6744df30044bf32e8bddef1`. Read the
[actual-package red/green HD record](../rc28-hd-rotation-integrity-2026-12-24/README.md)
for the standards, independent public synthetic fixtures and remaining
legacy trust/derivation limitations.

The official RC28 package remains unchanged and still contains the
observed failures. Its downstream Java Wallet candidate must not be
deployed as the finished product on that evidence. RC29 is a distinct
isolated candidate pending full official and downstream joint
verification, not a stable Release or mainnet/custody authorization.

## Additional actual contract failure and repair

The normal public WalletManager password change formerly rebuilt the
wallet and called its generic overwrite routine, which selected by
address rather than the requested wallet ID. When two separately valid
historical backup records sharing the same address were scanned, two
different IDs existed in the map. The d3c patched actual package was
tested with both HD and V3Mnemonic synthetic records: the prior
implementation returned success but did not change the requested file,
instead replaced the other record, whose previous password stopped
working. The target's new password did not work.

We also copied two valid synthetic records under each other's filenames
(before scan, without changing their bytes or cryptography); the old
generic overwrite behavior destroyed one scanned record. Both are
local historical backup consistency scenarios with the public BIP39
fixture, not external attacks or actual user files.

RC29 retains the d3c mnemonic/xpub consistency guards and changes only
HD/V3Mnemonic password-rotation persistence. Validate the rebuilt wallet's
same requested ID and address, require the intended file to be regular,
deserialize its contained record with the existing historical mapper,
check its own ID/address, and atomically replace **that same file**.
Do not reroute by address, merge, rename, delete or rewrite other
records. Misnamed files fail closed and stay intact; the ambiguous
record must be resolved explicitly before rotating. The public raw
V3 and other legacy wallet rotation paths are unchanged by this step.
This is not multi-process race locking, authentication of every old
metadata field, a new HD provider, or an automated historical migration.

[Before package observations](duplicate-misnamed-before.json) versus
[after isolated package observations](duplicate-misnamed-after.json):
both same-address duplicate cases now change the correct file/password,
preserving the other file byte-for-byte and its original password.
Both misnamed cases reject with TokenException, preserve both files
exactly, both IDs and both original passwords. The targeted local
preflight is an isolated copy, not this official candidate distribution.

## Cross-version compatibility

Using the actual official RC27 and RC28 core JARs, seven normal
public-synthetic mnemonic wallets per version were created through
the relevant real constructors and stored by the historical wallet
format: four Bitcoin HD BIP44/BIP49 main/test and three V3
(Ethereum/TRON/Filecoin). The final local preflight package scanned
all seven files from each version, rotated the password, rescanned
after each change, compared exact ID/address/primary key, mnemonic,
password validity and HD xpub/receive addresses to the independent
fixture. **14/14** cross-package cases passed; wrong-password attempt
left the original file untouched. No actual user-derived mnemonic,
wallet files, chain access or proof of settlement is present here.

New integrated tests repeat the seven-file roundtrip through actual
WalletManager storage, duplicate and misnamed backup cases, in addition
to the previous d3c normal BIP32/Identity and mismatch regression.
These are bounded public fixture checks and do not replace full
legacy HD migration or external review.

## Local candidate acceptance

- Java 21 locked Gradle run: **317/317** (292 core, 9 optional Bitcoin,
  8 Cardano and 8 TON), zero failures/errors/skips; all four HD/rotation
  and historical backup regression methods pass. Four-module Maven
  ZIP built locally, SHA256
  `258c21143a60e240e3d7578dd67f556e5db2a7ca130a8a4b1419ca281c7aef2f`;
  local actual core JAR SHA256
  `e3c099c2651859bec285c056b897003b87fc1731172d0fa86e734330b03b3af8`.
  Do not treat the local ZIP as the future official CI ZIP.
- Six package-layout positive/negative gate tests passed. An independent
  core-only consumer resolves/runs the actual extracted Maven archive
  successfully in both POM-only and Gradle module metadata modes,
  including new actual packaged HD xpub/receive, inconsistent mnemonic
  rejection and exact-ID duplicate-wallet public password rotation,
  alongside prior protocol checks.
- The local offline combined optional-module POM consumer cannot resolve
  the already-known uncached Kotlin common dependency
  `org.jetbrains.kotlin:kotlin-stdlib-common:2.3.10` (transitive to
  optional Bitcoin). This is a local cache limitation, not a proved
  source regression. The optional metadata-mode test is deferred rather
  than re-running the same offline resolution. Require both optional
  POM/module forms in official online CI. No unapproved cache deletion
  or global installation; other workspace tasks remain undisturbed.

## Package / deployment boundaries

The local isolated source builds uniquely versioned `3.0.0-rc.29`
Maven-layout artifacts. It retains the old API/DTO and previously verified
RC28 capability limits. Local full tests, actual POM/module artifact
consumers, official cross-JDK CI and precise uploaded artifact hashes
must be verified before recommending downstream **candidate testing**.
Do not overwrite RC28 or main/master. A new, separate joint Java Wallet
candidate must pin the exact official RC29 Maven ZIP and source, run
its own real application/DB and package consumers, and remain undeployed
until release/security acceptance. The previous RC28 research documents
remaining HD/private Identity algorithms, external/HSM behavior and
legacy public crypto dependencies; these cannot be declared resolved by a
version bump or this integrity guard.
