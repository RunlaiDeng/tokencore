# XRP Ledger X-address recipients

X-addresses carry a classic XRPL account and an optional destination tag in
a checksummed string. In particular, a recipient can give a wallet a single
string rather than an address and a separate tag. The XRPL transaction
still contains a classic destination and, when present, an unsigned 32-bit
`DestinationTag`.

```java
// The destination is the complete string supplied by the recipient.
XrpXAddress recipient = XrpXAddress.decode(recipientXAddress);
// The application reviews the decoded account, exact tag (possibly null)
// and network against the recipient's instructions before signing.
XrpPayment payment = XrpPayment.toXAddress(
    senderClassicAddress, recipientXAddress, XrpXAddress.Network.MAINNET,
    amountDrops, feeDrops, sequence, lastLedgerSequence);
TxSignResult signedPayment = payment.sign(ed25519Seed);
```

`XrpXAddress.encode(classicAddress, tag, network)` creates a shareable
address. Pass `null` only for no tag: `0L` is a real tag, as is any value up to
`4294967295L`. The codec rejects bad checksums, noncanonical reserved bytes,
and unsupported tag encodings. The payment factory requires an explicit
network and will not silently replace or discard an embedded tag. Existing
classic-address constructors and signed wire format are unchanged.

`MAINNET` accepts the `X` address prefix and `TEST_NETWORK` the `T` prefix.
The latter does not identify an individual test network. Prefix validation is
local input validation, not on-chain replay protection. The signed
transaction has no `NetworkID`; it does not cover chains that require one. For those networks, review the decoded fields and use the separate [classic-address NetworkID factory](xrp-network-id.md).
The caller independently verifies the actual chain, recipient and tag,
sender state, fee, and expiry. Check whether the recipient requires a tag
before initiating payment. The SDK does not discover tags, prepare network
state, broadcast, confirm, or verify funds received.

## Verification

The [XRPL address documentation](https://xrpl.org/docs/concepts/accounts/addresses)
describes X-addresses. The pinned [XRPLF JavaScript SDK](https://github.com/XRPLF/xrpl.js)
independently encodes the test vectors and signs their Payment transactions.
The Java regression checks both prefixes, an absent tag, tag zero, tag 42,
and the maximum tag against the SDK's encoded addresses, signed transaction
bytes and IDs. Negative cases cover a wrong network, invalid encoding and a
valid checksum over invalid tag fields. All fixtures use a public test seed
and are never submitted to a network.

Regenerate the fixture independently from the repository root with Node 24
and the normal Gradle dependencies already cached:

```sh
(cd interop/xrp && npm ci --ignore-scripts)
node interop/xrp/generate-xaddress-vectors.mjs | cmp - src/test/resources/xrp-xaddress-reference.json
./gradlew --offline :test --tests '*Xrp*PaymentTest'
```
