# Reviewed Bitcoin Taproot PSBTv0 with one to four inputs

The optional `tokencore-bitcoin` Java 11+ module keeps the single-input
`BitcoinTaprootPsbt.signReviewed` API and adds
`BitcoinTaprootPsbt.signReviewedInputs`. The latter accepts one to four
P2TR UTXOs controlled by the **same BIP86 internal key**, and independently
checks that each PSBT witness prevout, internal key, amount and
outpoint matches its approved position. No automatic wallet discovery,
multisig, multiple internal keys, script paths, annex, custom sighashes or
general PSBT metadata are supported.

Obtain each `TrustedPrevout(txid, vout, valueSats, scriptPubKey)` out of band,
on the intended network. Do not copy the prevout values out of the untrusted
PSBT. Review the complete unsigned transaction, including recipient, change,
ordering, locktime and fee cap, and pass its exact serialized bytes. The SDK
permits at most two positive P2TR or P2WPKH outputs. It rejects duplicate
outpoints, unreviewed input data, malformed/noncanonical maps, total-value
overflow and fees over the explicit cap. It signs with `SIGHASH_DEFAULT`
and uses the full ordered prevout set for every witness. It cannot establish
spendability, fees/feerate policy, broadcast, or confirmation.

The tests compare the exact reviewed outputs and BIP341 reference digests
with bitcoinjs-lib and independently verify each packed-JAR witness using
the pinned SDK. A separate Bitcoin Core 32.1 loopback regtest
also accepted a four-input transaction from the Maven-packaged module via
`testmempoolaccept` (315 vB, 5,000 synthetic satoshis fee). It used only
locally mined coinbases, disabled networking, and left the mempool empty.
This is not a public-network transaction, broadcast or confirmation. Check the installed Node package lock without lifecycle
scripts, then run:

```sh
npm ci --prefix bitcoin/interop --ignore-scripts --no-audit --no-fund
./gradlew :bitcoin:writeTaprootInteropClasspath
node bitcoin/interop/verify-taproot.mjs --classpath bitcoin/build/interop/taproot-classpath.txt
```

References: [BIP174](https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki),
[BIP341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki),
[BIP371](https://github.com/bitcoin/bips/blob/master/bip-0371.mediawiki),
and [BIP86](https://github.com/bitcoin/bips/blob/master/bip-0086.mediawiki).
