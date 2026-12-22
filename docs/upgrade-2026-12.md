# Wallet core modernization

This update preserves the existing public packages, storage serialization
formats, and release tags. The library still targets Java 8; maintainers run
its build on a supported modern JDK.

- Gradle 9.9.4 with an [official distribution checksum](https://gradle.org/release-checksums/),
  repeatable archive output, a locked dependency graph, and SHA-pinned CI actions.
- [Jackson 2.21 LTS](https://github.com/FasterXML/jackson/wiki/Jackson-Release-2.21)
  and aligned components, modern Guava/Commons/JUnit, and a Maven Central-only dependency graph in the 3.0 candidate. The Filecoin local integration uses only the adapter pieces
  it needs; Fastjson 1, the older duplicate Hutool aggregate, and the unused
  Spring Boot autoconfiguration dependencies are not carried in the library graph.
- [The official TRON SDK](https://github.com/tronprotocol/trident) replaces the
  older unpublished fork as a source dependency. Do not explicitly add the fork
  alongside the SDK: they share package names. Node-assisted methods still
  need an RPC provider; the new prepared-transaction signer does not.
- [EIP-1559](https://eips.ethereum.org/EIPS/eip-1559) signs valid positive
  chain IDs beyond the previous int range and supports access lists. Legacy
  call sites still compile. A disagreeing chain ID, negative quantities,
  invalid fee order, and invalid fields now fail before signing.
- Canonical, unpadded protocol-1 Filecoin addresses are available via
  `FilecoinAddressCreator.canonicalFromPrivateKey`, tested against an independent
  address vector. The old padded address spelling is retained for existing
  wallet storage/lookup; no legacy wallet is silently relabeled.
- Built-in chain names and previously registered definitions are protected
  from replacement. Bulk configuration is published as one snapshot after
  validation. Keystore writes use same-directory atomic replacement; keystore
  directories must be private and wallets use simple portable IDs.

## Not a migration or certification

Do not change the published Java-wallet dependency to an unverified build
automatically. Use a local composite test or a dedicated prerelease only after
checking the selected commit and its graph. Upgrade reproducibility and offline
vectors are not evidence of production custody safety.

The bitcoinj 0.14.7 type signatures and the EOS legacy signer adapter
are intentionally retained. The Filecoin implementation in the 3.0 candidate uses Maven Central libraries and independent protocol-1 transfer vectors. A bitcoinj major bump needs a separate migration of
the key/network types and independent golden tests for Bitcoin, derived chains,
format compatibility and historical wallets; changing a version number alone
is not sufficient. Other remaining work includes validating live testnet RPC
flows, checking restore/migration data from previous actual installs, and
reviewing operational key management for production. Live funds and deployment
are outside this change.
