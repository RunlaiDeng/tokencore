# Sui and NEAR ML-DSA-65 mnemonic recovery

These opt-in offline helpers recover a chain-specific 32-byte seed for the
SDK's existing native ML-DSA-65 signers. They use BIP-39, hardened private
derivation and the master label used by both chains, but intentionally keep
each chain's path separate.

| API | Explicit example path | Identity check |
| --- | --- | --- |
| `SuiMldsa65KeyMaterial` | `m/94'/784'/0'/0'/0'` | `SuiAddressCreator.fromMldsa65Seed` |
| `NearMldsa65KeyMaterial` (short) | `m/44'/397'/0'` | `NearTransfer.mldsa65AccessKey` |
| `NearMldsa65KeyMaterial` (full) | `m/44'/397'/0'/0'/1'` | `NearTransfer.mldsa65AccessKey` |

Each helper has a path builder and an overload with an explicit BIP-39
passphrase (mutable `char[]`). The two NEAR shapes follow
[NEP-649](https://github.com/near/NEPs/blob/master/neps/nep-0649.md); a wallet
discovering accounts must consider both conventional paths and its Ed25519
paths separately. This SDK is not a full discovery wallet.

For recovery, use the original English BIP-39 mnemonic, passphrase and exact
path, and independently compare the derived Sui address or full NEAR
access key with the intended identity before signing. The helpers accept
valid standard 12–24-word English mnemonics and normalize Unicode according
to BIP-39 without trimming the passphrase. Use 24 words for new ML-DSA-65
backups: the seed phrase's entropy can constrain security even with a
post-quantum signature. They do not generate mnemonic text, discover
accounts, add or rotate keys, import a Sui CLI secret string, store keys
in a keystore, or broadcast. For NEAR, verify the full authorized access key
and intended named account on the intended network; public key derivation
does not establish authorization. Do not use a recovered seed in other
protocols or algorithms. Clear mutable passphrase and seed arrays; the JVM
and crypto provider do not guarantee complete memory erasure.

A new Sui address is distinct from a classical address. This is not an
alias migration, multisig or an asset transfer. The existing
`SuiTransfer.signMldsa65` and `NearTransfer.signMldsa65` entry points remain
the explicitly selected, bounded offline payment APIs. The prior
[read-only network checks](live-network-readonly.md) observed protocol
activation, not live signed transactions or settlement by this SDK.

## Interoperability fixtures

- The five Sui cases are produced by the official TypeScript SDK
  `@mysten/sui@3.2.0`. The passphrase case explicitly computes the BIP-39
  root with Node's standard PBKDF2 then gives it to the SDK. To reproduce
  the public fixture (Node 24, no accounts or transactions):

  ```sh
  npm ci --prefix interop/sui --ignore-scripts --no-audit --no-fund
  node interop/sui/generate-mldsa65-vectors.mjs > /tmp/sui-pq-vectors.json
  cmp src/test/resources/sui-mldsa65-hd-reference.json /tmp/sui-pq-vectors.json
  ```

- The two NEAR mnemonic cases are taken from the final NEP-649's
  [published JSON](https://github.com/near/NEPs/blob/82c7bf5e1e21e7afc318e4e5796c5c25e6efe12f/neps/assets/nep-0649/test-vectors.json).
  The downloaded JSON SHA-256 is
  `40d8fb2ac73af9b6c061ab461fe07760cf5ded3b96e91040472e43125074572f`.
  The compact fixture retains the final node secret and SHA-256 of the
  official 1952-byte public key for each path; no expanded secret keys.
- The Java tests check seed identity, address/public-key fixtures,
  selected path, distinct chain domains, Unicode/whitespace and malformed
  input, and derived-key integration with the existing offline signers.
  The Java library uses its existing Bouncy Castle dependency and JCA HMAC.
  The Node oracle is a test-only tool, not a runtime dependency.

Sources: [Sui's documented account signatures and derivation](https://docs.sui.io/develop/transactions/transaction-auth/post-quantum-signatures),
[NEP-645 account signatures](https://github.com/near/NEPs/blob/master/neps/nep-0645.md),
and the [proposed ML-DSA SLIP-0010 extension](https://github.com/satoshilabs/slips/pull/1968).
The extension is adopted by these chain-specific schemes; it is not claimed
to be a globally ratified HD standard. ML-DSA-65 is a FIPS 204 signature
algorithm. ML-KEM (FIPS 203) is a key-establishment algorithm, not an
account signature. SLH-DSA (FIPS 205) is a different signature scheme.
These ML-DSA recovery helpers do not use ML-KEM or SLH-DSA. Aptos has a
separate [AIP-137 SLH-DSA account path](aptos-slh-dsa-128s.md).
No other chain's existing algorithm is replaced, and a compatible implementation is not
a FIPS module validation, independent audit, production custody or
live-settlement certification.
