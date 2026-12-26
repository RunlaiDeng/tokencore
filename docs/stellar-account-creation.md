# Unsponsored Stellar CreateAccount (offline)

A plain classic XLM `Payment` does not create its destination. Use the explicit
`StellarAccountCreation` entry point only when a reviewed, canonical, distinct
Stellar G-address does not yet exist on the selected network. It creates one
[`CreateAccount` operation](https://developers.stellar.org/docs/learn/fundamentals/transactions/list-of-operations)
with native XLM, using the source G-account and its Ed25519 signer.

Pass exact integers for the starting balance and the base reserve in stroops,
the intended transaction sequence, per-operation fee in stroops, and
Unix-second expiry. The [reviewed base reserve](https://developers.stellar.org/docs/learn/fundamentals/lumens)
must come from current ledger state on the selected network; the builder
requires the starting balance to cover twice that value and the balance plus
fee to fit signed int64. The reserve value is a local policy check, not XDR.
Confirm that the source can spend the amount and fee **in addition to**
retaining its own reserve and covering liabilities. The SDK does not query
account state or prove the caller's supplied values are current.

```java
StellarAccountCreation draft = new StellarAccountCreation(
    StellarPayment.Network.TESTNET, reviewedSourceG, reviewedNewAccountG,
    startingBalanceStroops, reviewedBaseReserveStroops,
    nextTransactionSequence, baseFeeStroops, expiresAtEpochSecond);
StellarPayment.Signed result = draft.sign(StellarPayment.Network.TESTNET, sourceSeed);
```

This profile is for a single unsponsored, non-muxed account creation: no memo,
fee bump, alternate operation source, or reserve sponsorship. It does not
generate or store a new key, broadcast, track confirmations, or promise funds
have arrived. Existing Payment/ChangeTrust/M-address signing stays unchanged.
The independent locked official JS SDK re-creates public/testnet envelopes,
checks the operation type and exact amount, verifies signatures, and rejects
using a test signature under the other network passphrase.
