# RC27 research follow-up: public Ethereum ECKey signing boundary

2026-12-24 UTC. An isolated research continuation of
[4282434](https://github.com/RunlaiDeng/tokencore/commit/4282434311cdffbc2ad5ecb3269f89951e604192)
(legacy Bitcoin software signing), retaining frozen master
`3188d29b8d3eeaa7f93685699a22ba66eedff1e3`. No Release, production approval,
deployment, or replacement RC27 artifact. The next consumer-facing candidate
requires a new version coordinate and separate validation.

## Result and exact compatibility boundary

The existing Ethereum byte-array API already signs with maintained
Bouncy Castle 1.87. The older public
`EthereumSign.signAsRecoverable(byte[], ECKey)` had continued to call
bitcoinj 0.14.7's signing API, whose software fallback uses old Spongy Castle.
This is a continuation of the inherited-code concern described by upstream
[BC CVE-2020-15522](https://github.com/bcgit/bc-java/wiki/CVE-2020-15522).
No key-leak demonstration or timing measurement was undertaken.

The local candidate uses existing BC1.87 secp256k1 signing only for exact
`ECKey.class` objects that hold plaintext software private keys and have no
key crypter; it wipes the temporary copy. It still compares recovery against
the recorded public key. The public method signature, 65-byte recoverable
signature encoding, low-s behavior, compressed/uncompressed key input,
watch-only/missing-key and encrypted-key errors are retained. The method still
delegates to `ECKey.sign` for subclasses, non-exportable and other unsupported
key objects and the explicit legacy fake-signature testing flag. In particular
a hardware/remote signer subclass is not forced to export private material.
The delegated fake test double was exercised; no real HSM or benchmarking
flag test is claimed. Ordinary `DeterministicKey` subclasses or other
software subclasses which still delegate to old bitcoinj remain unresolved;
public bitcoinj recovery and older key material code likewise remain.

A **byte-level exception** to the original behavior is explicitly documented.
For a fixed synthetic digest equal to the secp256k1 group order, the legacy
deterministic nonce path does not produce the same signature as RFC 6979's
modular reduction. The standard
[RFC 6979 §2.3.4](https://www.rfc-editor.org/rfc/rfc6979#section-2.3.4)
uses reduction modulo the group order; its equality boundary therefore maps
to the same nonce input as zero. Existing historical signatures in this
fixture still recover their expected public keys. This candidate does not
invalidate old signatures or change their wire format; it corrects the
deterministic byte result for that one extreme fixed prehash boundary rather
than perpetuating differing standard behavior.

## Independent comparison and tests

Six fixed 32-byte synthetic digests (including zero, order-1, order and max),
three fixed publicly documented-in-fixture scalars and two key compression
representations: 36 cases. The original official frozen RC27 core JAR was
used directly to produce the baseline fixture. An independent
[ethers SigningKey](https://docs.ethers.org/v6/api/crypto/#SigningKey)
oracle produced expected bytes and independently recovered the public key
for both original and candidate fixture signatures. Actual candidate
packaged JAR matches **36/36** independent standard signature bytes and
correct recoveries; **30/36** old RC27 byte strings are unchanged; exactly
**6/36** group-order-equality rows change, in agreement with the independent
oracle and exact RFC boundary. All 36 old fixture signatures recover the
original keys too.

The already cached public SDK has package metadata and repository lock version
**ethers 6.18.0**, SHA-512 integrity pinned in the existing lock; its internal
runtime version export reports **6.17.0**. Both observations are retained rather
than incorrectly describing either as the sole version. All 1301 installed
ethers tar members exactly matched the cache tar bytes and lock SHA-512; the
independent Noble curves 1.2.0 (151 files) and hashes 1.3.2 (142 files) were
likewise verified. Exact integrity, local JAR identifier, fixture hashes and
logs summarized in [verification.json](verification.json). The
[local oracle script](verify-ethers-oracle.cjs) is reproducible against
these pinned modules with the original synthetic TSV. It does not construct
transactions, invoke networking or access private user data.

Three new Java test cases validate all fixture rows, prove delegated callback
execution without secret extraction and check watch-only, encrypted, invalid
digest and inconsistent-recorded-public-key handling. All four locked Java21
suites passed: core 276, Bitcoin 9, Cardano 8, TON 8 (301 total). This includes
the previous 7-row legacy Bitcoin patch. A locally packaged candidate was
run directly against the oracle fixture; not published to any repository.
Other Java runtimes, online CI, hardware signer, live payments, production
financial custody or side-channel/security certification were not tested.
No account, user key, transaction, funds or broadcast was used in the new
Ethereum checks.

## EOS signing remains two distinct release blockers

Actual immutable RC27 core and public EOS4J1.0.1 JAR bytes were statically
inspected, rather than inferring security from the dependency name:
1. Legacy raw EOS buffer signing and multisigning use the first-party
   `EOSSign` WIF/byte variants and `EOSECDSASigner`/custom nonce calculator
   with Spongy Castle EC math. Legacy EOS K1 canonical signature generation
   uses a repeated-signature selection behavior, not the ordinary Ethereum
   low-s method; see
   [historic EOSIO canonical-rule discussion](https://github.com/EOSIO/eos/issues/6699)
   and [Antelope transaction digest and verification model](https://github.com/AntelopeIO/docs/blob/main/docs/04_protocol/02_transactions_protocol.md).
   A blind substitution of the generic Ethereum signer would not establish
   protocol acceptance/byte compatibility. This path was not modified.
2. Legacy EOS structured transfer invokes `OfflineSign.transfer` from the
   resolved [public EOS4J 1.0.1 project](https://github.com/qyvlik/eos4j);
   bytecode shows its own Ecc/EccTool/Ecdsa library routines (2019 artifact),
   not the Spongy Castle provider for this path. It needs modern maintained
   signer/protocol replacement, not a claim that the same upstream SC advisory
   is directly assigned to this different implementation. This path was not
   modified either.

Before graduating a unified new RC, use independent Antelope-compatible
canonical K1 signature/recovery and historical transaction/ABI vectors for
both EOS paths, preserve or explicitly gate old API contracts, and retest
remaining old derived-key and third-party delegates. Review whether remaining
legacy APIs should be isolated, replaced, or deprecated; exclude obsolete
providers only after no required runtime references remain. No speculative
key-leak claim or proof-of-exploitation is made here.
