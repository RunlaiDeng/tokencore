# RC27 dependency review and isolated legacy Bitcoin signing hardening

Research-only, 2026-12-23. Immutable baseline: master commit
`3188d29b8d3eeaa7f93685699a22ba66eedff1e3`, official RC27 CI run
[51444247718](https://github.com/RunlaiDeng/tokencore/actions/runs/51444247718),
official Maven-layout source and binary bundle. The candidate code in this
branch is **not** a release, not a replacement RC27 artifact, not production
custody approval, and not a claim that all old crypto paths are remediated.
A future candidate must have a new distinct version before packaging for
consumers.

## Inventory and known notices

The official bundle's SOURCE_COMMIT and source archive identify the immutable
baseline. The four archive locks exactly match the local review copy:
core, Bitcoin, Cardano and TON. [Inventory](lock-inventory.json) enumerates 100
unique exact Maven coordinates: 89 participate in at least one runtime
classpath (includes platform/BOM and empty/capability artifacts), ten are
JUnit/test-only, and Gson 2.8.9 is compile/test-compile only (runtime 2.15.0).
Locks are not a universal downstream SBOM.

The actual official staged package was separately resolved using a consumer
of POM-only and of Gradle module metadata. Both core-only configurations
resolved 57 external compile components (55 artifacts) and 65 runtime
components (63 artifacts), with no unexpected selected versions. The all-four
modules' compile selection also resolved; combined runtime resolution in the
local offline cache lacked metadata for Kotlin stdlib-common 2.3.10 in both modes.
This is an observed offline limit, not a demonstrated defect in the original
published metadata. The original official online RC27 CI previously verified
the combined consumer. [Recorded resolution](artifact-consumer-inventory.json).

Official [GitHub advisory API](https://docs.github.com/en/rest/security-advisories/global-advisories)
checks at 2026-12-23 23:46 UTC: seven exact-coordinate queries returned HTTP
200, no pagination, zero reviewed matching version records. A mixed positive
control using known old bitcoinj 0.17.0, Retrofit 2.4.0 and Protobuf 3.25.3
returned four expected advisories. [Query index](advisory-index.json) includes
public query inputs, response digests and advisory range evidence. This result
does not cover all forked, embedded, native, shaded or unindexed code, upstream
end-of-maintenance, or unreviewed/no-package notices.

- [bitcoinj maintainers' CVE-2026-44714](https://github.com/bitcoinj/bitcoinj/security/advisories/GHSA-hfcf-v2f8-x9pc):
  reviewed affected range 0.15 through before 0.17.1; pinned 0.14.7 is **not
  affected by that particular reported fast-path bug**. It is still old,
  and upgrading changes public API key/network types.
- [Retrofit upstream path traversal fix](https://github.com/square/retrofit/commit/b9a7f6ad72073ddd40254c0058710e87a073047d)
  and [upstream XML converter fix](https://github.com/square/retrofit/pull/2735):
  indexed CVE-2018-1000850 and CVE-2018-1000844 ranges end before 2.5.0, the
  runtime version here. Retrofit 2.5.0 remains a legacy maintenance concern.
- [Protobuf Java maintainer advisory CVE-2024-7254](https://github.com/protocolbuffers/protobuf/security/advisories/GHSA-735f-pc8j-v9w8):
  3.25.5 is fixed on this series; actual 3.25.9 is outside the reported range.
- OkHttp 4.12.1 is outside [CVE-2021-0341](https://github.com/advisories/GHSA-3cqm-mf7h-prrj)
  and includes the [maintainer-reported certificate blocklist patch](https://gist.github.com/swankjesse/de8828e357a4d3fc8ebe1ca14ec2bc9f)
  for CVE-2026-111943. The no-package
  [CVE-2026-129482](https://github.com/advisories/GHSA-p22c-cv6w-qc6x)
  concerns optional explicitly configured certificate pins; no first-party
  TokenCore certificate pin configuration was found. This does not certify
  consumers' pinning logic or external custom transport settings. Traditional
  TRON APIs can contact RPC servers; typed offline builders do not imply all
  legacy transport paths are offline.
- [Current BC 1.87 upstream security release](https://www.bouncycastle.org/resources/new-release-bouncy-castle-java-1-87/)
  is used by modern typed signing adapters, but the transitive/legacy
  Spongy Castle provider is a separate artifact and cannot be assumed patched.
  Native secp256k1 and shaded gRPC/Netty internals need independent upstream
  provenance and analysis. [Netty 4.2.21 upstream release](https://netty.io/news/2026/11/16/4-2-21-Final.html)
  identifies the locked standard Netty family; no version-specific reviewed hit
  was returned for the listed coordinates.

## Concrete maintenance/security issue and bounded fix

The actual RC27 staged POM and resolved runtime JARs include
bitcoinj-core 0.14.7 and Spongy Castle core 1.51.0.0. The latter is the
[maintainer's Android repackage of BC 1.51](https://github.com/rtyley/spongycastle/releases).
The upstream [BC maintainer notice CVE-2020-15522](https://github.com/bcgit/bc-java/wiki/CVE-2020-15522)
describes a timing-related private-key risk when repeated deterministic ECDSA
operations are observed, corrected in BC >=1.66. The fork's coordinate has no
matching reviewed GitHub advisory. Static inspection of the actual old JAR
confirms its deterministic EC signing/normalization path lacks the newer
upstream mitigation; this is an inherited-code concern, not evidence of
observed private-key disclosure or a new CVE assignment to the fork.

Actual RC27 has six internal legacy Bitcoin transaction signing call sites
using bitcoinj's old software signer. They create their own software keys;
none accepts a caller-supplied custom/HSM signer. The isolated candidate routes
all six through the existing maintained BC1.87 `Secp256k1PrivateKey` adapter,
retains legacy public types, canonical signatures and transaction encodings,
and wipes the temporary copied key bytes. This is a narrow transition step,
not a total removal of SpongyCastle or a side-channel certification:
legacy key derivation/serialization and public BitcoinJ types persist;
EOS/EOS4J legacy signers and the public Ethereum ECKey overload still require
separate compatibility planning. Modern typed operations already using the
maintained provider are unchanged. Do not blanket-exclude an artifact that
other legacy classes still require.

Before a new candidate is considered, migrate or gate the remaining legacy
signing APIs without breaking external signer contracts, review key derivation
and any stale transport paths, then build a uniquely versioned candidate,
check both metadata consumer modes, rerun Java8/11/21/25 and independent
protocol-vector CI, coordinate Java Wallet dependency changes, and obtain
separate real-world security/custody review. No version-only bump is sufficient.

## Validation

[Verification record](verification.json) identifies the original CI bundle,
actual JAR hashes, two immutable fixture sets and local logs. The new golden
fixture was generated directly using the frozen official core JAR and fixed
synthetic testnet keys and nonexistent previous outputs. Seven rows exercise
all six legacy internal public transaction entry points, including compressed
and uncompressed WIF, Omni, fee-provider and multi-wallet cases, and nested
SegWit. All signed bytes, txids and (where present) wtxids match exactly in the
new locally built research JAR. Static bytecode confirms six former old-signer
calls became six calls to the maintained provider adapter (the old dependency
itself remains). JDK21 locked tests: 298 passed, zero failed or skipped
(core273; Bitcoin9; Cardano8; TON8). This branch is outside the normal
publishing/CI branch triggers, and no new RC artifact or Release was published.
The original RC27 bytes remain unchanged. No real account, private user key,
funds, broadcast, timing measurement, adversarial exploit, or live network
transaction was involved. The new candidate's other JDKs and online CI are
not yet verified.
