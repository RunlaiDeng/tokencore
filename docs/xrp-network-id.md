# Explicit NetworkID for an offline XRP Ledger Payment

The [XRPL common-fields specification](https://xrpl.org/docs/references/protocol/transactions/common-fields#networkid) requires NetworkID to be omitted on networks with IDs 0 through 1024 and included on networks with IDs 1025 or higher. The opt-in factory below accepts only IDs 1025 through 4,294,967,295 and puts the exact uint32 in the canonical bytes before signing. The existing classic constructor and X-address factory still omit this field and are unchanged.

```java
// Review the actual ledger's reported ID and all payment inputs independently.
XrpPayment payment = XrpPayment.forNetworkId(
    senderClassicAddress, recipientClassicAddress, reviewedNetworkId,
    amountDrops, feeDrops, sequence, lastLedgerSequence, reviewedDestinationTag);
TxSignResult result = payment.sign(ed25519Seed);
```

This factory accepts two classic addresses. Review and supply the destination tag separately; `null` means no tag and `0L` is a real tag. If a recipient supplied an X-address, review its decoded classic address, tag, and prefix before selecting a network. A main/test prefix does not identify an individual ledger and is not a numeric network ID. Neither this SDK nor its offline vectors verify that a node, network ID, account, fee, sequence, or expiry is appropriate. There is no RPC, activation, broadcast, chain settlement, or claim that any particular sidechain accepts the transaction.

The locked [XRPLF JS SDK](https://github.com/XRPLF/xrpl.js) independently signs four synthetic cases (IDs 1025, 1026, 65535, and uint32 max). Its decoder checks exact NetworkID and destination fields, and its verifier confirms that changing just the ID invalidates the signature. The Java tests compare the complete signed bytes and transaction IDs, reject IDs outside the opt-in range, and retain the existing legacy fixture. All fixtures are public and unfunded and must never be broadcast.

```sh
npm ci --prefix interop/xrp --ignore-scripts --no-audit --no-fund
node interop/xrp/generate-network-id-vectors.mjs | cmp - src/test/resources/xrp-network-id-reference.json
./gradlew :test --tests '*Xrp*PaymentTest'
```
