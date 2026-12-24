# RC27 research: maintained Antelope K1 signer for first-party legacy EOS entrypoints

2026-12-24 UTC. Cumulative isolated research after
[5c0c96a](https://github.com/RunlaiDeng/tokencore/commit/5c0c96ac43a7cca603c8377a294dfbd46ff82410),
keeping immutable master `3188d29b8d3eeaa7f93685699a22ba66eedff1e3` and its
original RC27 artifact unchanged. No replacement RC27 version, release,
deployment or production security approval.

## Precisely what changed

The original first-party raw and WIF `EOSSign.sign(byte[], ...)` path
uses an old Spongy Castle custom signing class and nonce calculator. The
candidate switches those two public entrypoints to the already locked
Bouncy Castle 1.87 ECDSASigner and maintained HMAC nonce calculator hooks;
there is no copied ECDSA, elliptic-curve or HMAC implementation.

The personalization rule is not arbitrary: the current
[WharfKit Antelope SDK's K1 signing implementation](https://github.com/wharfkit/js/blob/master/packages/antelope/src/crypto/sign.ts)
uses one retry-personalization byte starting at 1, low-s signing, and the
additional Antelope K1 canonical compact predicate. BC's two additional-input
hooks support the same personalization. The candidate checks canonical
32-byte r/s encodings and uses every unique byte-sized attempt at most once
(maximum 256). If no acceptable candidate is found, it fails rather than
wrapping the counter and repeating rejected outputs.

The compact format, compressed-key recovery header (31 through 34), low-s,
65-byte payload and K1-specific checksum/Base58 representation are
maintained. See the
[Antelope compact signature recovery implementation](https://github.com/AntelopeIO/fc/blob/main/src/crypto/elliptic_secp256k1.cpp)
and [legacy official EOSJS K1 canonical behavior](https://github.com/EOSIO/eosjs/blob/master/src/PrivateKey.ts).
The exact input key is derived by modern BC; older bitcoinj public recovery
uses only the digest, signature and public values. The candidate does not
remove all old provider references from the package.

Both public EOS APIs retain standard valid input formats. Raw input requires
a 32-byte valid nonzero K1 scalar below the group order, and 32-byte digest.
Standard legacy EOS WIF is checksum-valid and encodes version 0x80 followed
by exactly 32 scalar bytes (as produced by WharfKit `toWif()`). Previously
unvalidated non-EOS versions, compressed-Bitcoin WIF suffixes and invalid
raw scalars/lengths are now deliberately rejected. Modern PVT_K1 or other
key-type formats were not added to this legacy API. The WIF-only decoded
temporary buffer is cleared; raw caller-owned bytes are not mutated.

**Deterministic byte compatibility is not asserted.** The old custom nonce
selection differs from the current SDK's canonical personalization. All
36 fixed original RC27 signatures in the reviewed fixtures independently
verify and recover their original public key; all 36 newly produced signature
strings change, and all 36 match the authoritative current SDK exactly. The
same key, digest, canonical wire format and correct recovery are retained.
Historical original strings from these fixtures are not invalidated. A
reviewer relying on the exact old deterministic signature bytes must account
for the change; no transaction IDs or existing stored signatures are
rewritten.

## Independent public SDK proof and test result

The public registry published `@wharfkit/antelope@4.0.2` and declared
`@noble/curves@2.2.0`, `@noble/hashes@2.2.0`, `pako@3.0.1`, and
`bn.js@5.2.5` as dependency versions/range bases. A standalone local SDK
environment downloaded those exact public tarballs, verified the registry
SHA-512 integrity for every tarball, and extracted only package files, without
lifecycle scripts. [public-sdk-integrity.json](public-sdk-integrity.json)
records the public URLs, versions, integrity identifiers and file counts.

Three fixed openly declared synthetic key scalars, six fixed 32-byte digests
per key (including zero, group order, group order minus one, maximum), and two
public raw/WIF representations: 36 signature cases. The original fixture came
from the actual frozen official RC27 JAR. The independent oracle
[verify-wharfkit-oracle.mjs](verify-wharfkit-oracle.mjs) uses only public
SDK signing, parsing/checksum, low-s/canonical checks, independent verification
and public-key recovery. Ten of the 18 distinct test inputs actually require
a canonical retry under the SDK's rule, so the fixtures cover both first and
later accepted candidates. The newly built local research **packed JAR**
matched the SDK's 36/36 expected signature strings and all verify, recover,
canonical and checksum checks. Old fixture signatures also pass all of these
checks. This is synthetic offline SDK conformance, not live chain settlement
or timing/side-channel certification.

The independent [wrapper oracle](verify-wrapper-oracle.mjs) additionally
computes a digest over four arbitrary bytes deliberately not representing a
serialized transaction, a synthetic chain ID, and zero context bytes. Three
actual first-party wrapper paths (deprecated raw WIF, multisign legacy WIF,
and multisign raw key) preserve the digest and original opaque ID contract
and match the oracle signatures. No valid transaction was prepared or sent.

Three new Java regressions exercise the two public signing APIs, malformed
inputs and the wrapper branches. All four locked JDK21 suites succeeded:
**304 passed** (core 279, Bitcoin 9, Cardano 8, TON 8), zero failed/skipped.
Static actual candidate JAR inspection found no reference from EOSSign to
the obsolete private signing class, custom nonce calculator or Spongy crypto,
and one reference to the new maintained signing adapter. Public recovery and
other legacy classes remain. [verification.json](verification.json) contains
baseline and local-only JAR hashes, fixture digests, test counts and log
identifiers. No candidate Java8/11/25 or new public CI was run.

## Unresolved paths and next RC gate

The public old `EOSECDSASigner` and `MyHMacDSAKCalculator` retain their
Spongy-typed API for existing external callers; this candidate stops
first-party EOSSign from using them, not potential direct external callers.
Legacy EOS key derivation/keystore public-key generation and other old
BitcoinJ types still need separate modernization.

The *other* EOS path, structured `EOSTransaction.signTransaction(password,
wallet)`, still invokes the actual EOS4J1.0.1 `OfflineSign.transfer`
artifact (its private signing code is its own old ECC, not the first-party
Spongy signer). A transfer must preserve the actual ABI, transaction bytes,
chain ID/context and correctly formed canonical signatures; replacing the
reported result after old signing would still execute old private crypto.
No such change was made. It separately needs maintained signing and
independent ABI/digest/transaction fixture coverage or explicit gating.
Do not declare this as a proven vulnerability merely by analogy with the
[BC CVE-2020-15522](https://github.com/bcgit/bc-java/wiki/CVE-2020-15522)
historical mitigation. No timing exploit or key recovery attempt was made.

The accumulated BTC, ordinary Ethereum and first-party raw EOS fixes are
research only. Before any new consumer RC, settle the remaining legacy
contract/dependency decisions, select a unique new version coordinate,
rerun Java8/11/21/25, independent official CI/packaging/consumer matrix and
Java Wallet compatibility. Do not reuse or overwrite the already verified
RC27 Maven coordinate. No real user key, account, asset, live transaction,
broadcast, production deployment or public Release was involved.
