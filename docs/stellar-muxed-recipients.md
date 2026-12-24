# Stellar muxed recipient payments (offline)

A [Stellar M-address](https://developers.stellar.org/docs/build/guides/transactions/pooled-accounts-muxed-accounts-memos)
routes a classic payment to a pooled G-account with an embedded unsigned
64-bit ID. The ID is part of the XDR payment destination, not a separate
transaction memo. An M-address does not create a new on-ledger account.

- `StellarMuxedAddress.parse(mAddress)` checks the canonical SEP-23 encoding
  and exposes the exact `getBaseAccount()`, `getId()` and `getAddress()`.
  Display all intended recipient information for review. `of(base, id)`
  encodes an explicitly reviewed pair. ID 0 is not an absent ID.
- `StellarPayment.nativeToMuxed(network, senderG, recipientM, stroops,
  sequence, baseFee, expiresAt)` builds one classic native XLM payment.
- `StellarPayment.issuedAssetToMuxed(network, senderG, recipientM, code,
  issuerG, amountUnits, sequence, baseFee, expiresAt)` builds one classic
  issued-asset payment. The sender, destination base account and issuer
  must be distinct, so an M-address cannot turn an issuer or self payment
  into a holder-to-holder payment.
- These helpers attach no memo. The original G-to-G methods still accept
  separately supplied memo IDs and reject M-addresses, preserving their
  preexisting behavior. M-addresses are not accepted as sources or issuers.

Confirm the recipient supports this routing method and verify its base
G-account, current sequence, fees and expiry on the intended network through
a trusted source. For an issued asset, also verify both base accounts'
trustlines, authorization, reserves and receiving capacity for the exact
case-sensitive code and issuer. Specify exact amounts in seven-decimal
base units. The destination itself does not encode a network. Sign with the
expected network and matching Ed25519 sender seed.

The result is signed envelope XDR and a network-bound transaction hash, not
proof of a payment or correct off-chain credit. No RPC, broadcast, live
settlement, account activation, Soroban, or muxed sources are implemented.
If a destination expects a traditional G-address and a memo instead, use
the existing G-address path only as instructed by that recipient.

## Interoperability

The locked Stellar Foundation JS SDK provides five public synthetic vectors.
It independently encodes and decodes the operation, exact routing ID
(including 0, the high bit and maximum uint64), G-account, asset, amount and
absent memo. Java compares the full signed envelopes and hashes. No fixture
account is funded; do not send funds to these addresses.

```sh
npm ci --prefix interop/stellar --ignore-scripts --no-audit --no-fund
node interop/stellar/generate-muxed-vectors.mjs | cmp src/test/resources/stellar-muxed-payment-reference.json -
./gradlew :test --tests '*Stellar*'
```

Reference: [SEP-23](https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0023.md).
