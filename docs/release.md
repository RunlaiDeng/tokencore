# Releasing Tokencore without the historical build service

RC38 adds [public receive-address checks](receive-address-review.md) and
[EVM transaction review](evm-transaction-review.md), including a type-2
unsigned digest. The existing signing APIs remain available. Review is
opt-in and does not authorize or execute transactions.

This source tree builds **3.0.0-rc.38**. An Actions artifact does not become a
stable distribution until an approved GitHub Release is published. Do not
create `v3.0.0` while acceptance remains open. Historical tags are not rewritten.

## Consumer

This candidate uses Maven coordinate `io.github.runlaideng:tokencore:3.0.0-rc.38`.
The unsuffixed `3.0.0` coordinate is reserved for a separately approved stable
build. Dependencies resolve from Maven Central; Tokencore itself is not a
Central listing. The CI Maven-layout ZIP is a candidate, not a GitHub Release.

For an approved artifact, verify the Maven ZIP against the expected SHA-256
recorded in your dependency configuration, then extract it. Keep the
repository scoped to this module so it does not shadow Maven Central modules:

```groovy
repositories {
    exclusiveContent {
        forRepository { maven { url = uri('/path/to/verified-tokencore-maven-directory') } }
        filter {
            includeModule('io.github.runlaideng', 'tokencore')
            includeModule('io.github.runlaideng', 'tokencore-ton')  // optional
            includeModule('io.github.runlaideng', 'tokencore-cardano')  // optional
            includeModule('io.github.runlaideng', 'tokencore-bitcoin')  // optional
        }
    }
    mavenCentral()
}
dependencies {
    implementation 'io.github.runlaideng:tokencore:3.0.0-rc.38'
    // implementation 'io.github.runlaideng:tokencore-ton:3.0.0-rc.38'  // Java 11+
    // implementation 'io.github.runlaideng:tokencore-cardano:3.0.0-rc.38'  // Java 11+
    // implementation 'io.github.runlaideng:tokencore-bitcoin:3.0.0-rc.38'  // Java 11+; native libsecp256k1
}
```

No PAT or paid account is required to download public stable Release assets.
Never mix these classes with the old build-service artifact on the same classpath.
RC26 was used by different development commits, so pin a verified source commit
and archive digest when resolving an existing RC26 consumer. RC30 is an isolated new coordinate for cumulative legacy signing,
key boundary and unified raw/mnemonic password-rotation integrity research; frozen
RC27, RC28 and RC29 coordinates and bytes remain unchanged. The earlier official
packages still contain reproduced wallet-integrity defects and is not a
deployment substitute.
Do not overwrite or redistribute a different binary under an already consumed
coordinate. RC30 retains Guava and EOS4J (legacy public constructor types)
explicitly at compile scope. This does not re-certify EOS network functionality
or certify delegated external signers. The [research acceptance record](research/rc28-legacy-key-boundary-2026-12-24/README.md)
documents residual private HD and externally selected legacy signer limits.
The [RC29 integrity report](research/rc29-wallet-rotation-integrity-2026-12-24/README.md)
adds verified exact-ID password rotation and initial receive-address checks,
not a private HD provider migration. The [RC30 evidence](research/rc30-unified-wallet-rotation-2026-12-24/README.md)
extends the exact stored identity contract to recognized raw wallet formats,
refreshes every recognized mnemonic credential, and explicitly rejects
unsupported EOS rotation and unknown stored extensions; it is not a recovery,
chain certification or external signer audit. RC31 adds separate
[Stellar muxed payment recipient APIs](stellar-muxed-recipients.md) without
changing the existing G-address methods or rewriting RC30 artifacts. RC32 adds
an opt-in [XRPL native payment NetworkID](xrp-network-id.md) without rewriting
RC31 artifacts or changing legacy signing bytes. RC33 adds the separate
[unsponsored Stellar CreateAccount](stellar-account-creation.md) signer
without altering payment/trustline bytes or rewriting RC32 artifacts. RC34
adds [Bitcoin public witness address encoding](bitcoin-witness-addresses.md).
RC35 adds [explicit SS58 AccountId32 formatting](ss58-accountid32.md)
without changing legacy Polkadot behavior or replacing RC34 artifacts.
RC36 adds [XDC public address formatting](xdc-address-format.md) without
changing EVM validators, Wallet routes or RC35 artifacts.
RC37 adds independent [TON basechain/masterchain address formatting](ton-public-address.md)
without changing the optional wallet module or rewriting RC36 artifacts.
Official CI artifacts and the downstream exact-artifact smoke tests, when
successful, establish candidate reproducibility only. Do not publish stable
3.0.0 until separate review and joint acceptance.

## Maintainer gates

1. Review and run regression suites on JDK 21/25, Java 8 for the core and
   Java 11 for the optional TON, Cardano and Bitcoin modules.
   Verify an independent consumer resolving exclusively from the extracted
   Maven archive and Maven Central, in both Gradle module and Maven POM-only
   modes (no project classpath). Exercise the core on Java 8 and the four
   modules together on Java 11 using the independent SDK fixtures. Run
   java-wallet against the exact candidate Maven ZIP and compare its hash. The candidate
   verification CI selects the preinstalled, image-managed JDKs from GitHub's
   `ubuntu-24.04` runner and verifies their actual Java majors before building.
   This includes Java 8, which the current `ubuntu-latest` image does not supply,
   and avoids resolving JDK downloads at job runtime. The manual stable-release
   workflow is separate and is not run by candidate CI.
2. Build the staged artifact on the exact tracked source tree. The archive
   contains a versioned JAR, POM, Gradle module, sources and Javadoc for each
   artifact. Each asset,
   and a Git archive of the corresponding GPLv3 source **including the build
   scripts**, appears in `SHA256SUMS`; `SOURCE_COMMIT` pins the source commit.
   Before staging, enforce the exact Maven archive layout, verify all artifact
   sidecars and Gradle variant file hashes and sizes, and reject unrelated
   files or inconsistent existing output. CI tests corrupt and stale inputs
   against the actual Maven ZIP. A digest detects inconsistent bytes but is
   not a digital signature or proof of audited code. All runtime dependencies
   are separately resolvable from Maven Central.
   Check runtime dependencies for public advisories. The legacy EOS Java
   adapter continues to work with patched OkHttp 4.12.1; the unused, obsolete
   HTTP transport for bitcoinj's BIP70 PaymentSession is excluded. BIP70 is
   not a supported Tokencore API. An offline test or dependency database
   scan does not replace a security audit or production network acceptance.
3. After project acceptance, commit the stable X.Y.Z version to `master` and
   complete its CI and joint candidate test. Run the **Stable release** Actions
   workflow manually with that version, exact master SHA, expected jointly
   tested Maven ZIP SHA-256, and explicit `publish`. Without `publish` it only
   stages verified assets. Upload occurs only in a separate contents-write job
   after build and checksum validation. Tag conflicts and changed master fail
   closed; never replace an existing release or tag. Recheck the public release
   and download/check the published asset from an anonymous session.

Release dependency review on 2026-12-22 queried OSV for the 81 unique public
Maven coordinates in the three resolved runtime classpaths. No published
IDs were returned for this candidate after fixing the previous
[OkHttp advisory](https://github.com/advisories/GHSA-3cqm-mf7h-prrj).
That check does not cover unreported issues, application configuration,
test/CI dependencies, or vulnerability reachability. The EOS compatibility
regression uses a mock response and does not reproduce the advisory.

Release builds intentionally avoid signing real transactions, handling user
keys, and deploying network infrastructure. Build compatibility minimum is a
currently supported Gradle JDK, with JDK 21 recommended; Tokencore targets
Java 8 while the optional TON, Cardano and Bitcoin modules target Java 11, with
separate runtime tests.
