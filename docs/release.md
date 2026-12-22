# Releasing Tokencore without the historical build service

The source branch currently builds **3.0.0-rc.3**. An Actions candidate is not
a published stable version. Do not create `v3.0.0` while 3.0 acceptance remains
open. Historical tags are not rewritten.

## Consumer

A verified stable release will use Maven coordinate
`io.github.runlaideng:tokencore:3.0.0`. Source candidate versions use their
explicit suffix (for example `3.0.0-rc.3`). All external dependencies use Maven
Central; the Tokencore package is provided in a public GitHub Release
Maven-layout ZIP, not a Central listing or a Maven endpoint.

For an approved artifact, verify the Maven ZIP against the expected SHA-256
recorded in your dependency configuration, then extract it. Keep the
repository scoped to this module so it does not shadow Maven Central modules:

```groovy
repositories {
    exclusiveContent {
        forRepository { maven { url = uri('/path/to/verified-tokencore-maven-directory') } }
        filter { includeModule('io.github.runlaideng', 'tokencore') }
    }
    mavenCentral()
}
dependencies {
    implementation 'io.github.runlaideng:tokencore:3.0.0-rc.3'
}
```

No PAT or paid account is required to download public stable Release assets.
Never mix these classes with the old build-service artifact on the same classpath.

## Maintainer gates

1. Review and run regression suites on JDK 21/25 and Java 8 consumer runtime.
   Run java-wallet against the exact candidate Maven ZIP and compare its hash.
2. Build the staged artifact on the exact tracked source tree. The archive
   contains a versioned JAR, POM, Gradle module, sources and Javadoc. Each asset,
   and a Git archive of the corresponding GPLv3 source **including the build
   scripts**, appears in `SHA256SUMS`; `SOURCE_COMMIT` pins the source commit.
   All runtime dependencies are separately resolvable from Maven Central.
   An offline test is not a security audit or production network acceptance.
3. After project acceptance, commit the stable X.Y.Z version to `master` and
   complete its CI and joint candidate test. Run the **Stable release** Actions
   workflow manually with that version, exact master SHA, expected jointly
   tested Maven ZIP SHA-256, and explicit `publish`. Without `publish` it only
   stages verified assets. Upload occurs only in a separate contents-write job
   after build and checksum validation. Tag conflicts and changed master fail
   closed; never replace an existing release or tag. Recheck the public release
   and download/check the published asset from an anonymous session.

Release builds intentionally avoid signing real transactions, handling user
keys, and deploying network infrastructure. Build compatibility minimum is a
currently supported Gradle JDK, with JDK 21 recommended; the artifact targets
Java 8 and has an explicit Java 8 runtime test.
