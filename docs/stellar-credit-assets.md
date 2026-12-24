# Classic Stellar issued assets (offline)

Stellar's classic credit assets are identified by both a case-sensitive
asset code and issuer G-address. An issued asset with a code resembling
a familiar token or XLM is not the same as a different issuer's token
or the native asset. Outer application configuration must display and
independently confirm both values and the intended network before signing.

Two explicit additions use the existing Stellar Java SDK:

- `StellarPayment.issuedAsset(network, sender, recipient, code, issuer,
  amountUnits, sequence, baseFee, expiresAt, memoId)` builds exactly one
  classic credit Payment between distinct non-issuer holders. The original
  `new StellarPayment(...)` still builds a native XLM payment. This new API
  is neither an issuance nor a redemption operation.
- `new StellarTrustline(network, holder, code, issuer, limitUnits, sequence,
  baseFee, expiresAt, memoId)` builds one ChangeTrust operation with an
  explicit positive limit. That operation may create a line or change an
  existing line's limit; inspect its current balance, liabilities, and
  reserve consequences first. A zero-limit removal is not supported.

Specify amounts and limits directly in the classic protocol's seven-decimal
base units: one unit means 0.0000001 of that asset, and the largest supported
value is positive signed int64. The amount is not inferred from a currency
symbol or rounded. Each base fee is in XLM stroops; trustline creation may
require additional XLM reserve. Supply the exact **new** transaction sequence,
absolute expiry (seconds), and optional unsigned 64-bit memo ID. Both paths
require the expected Public or Testnet network and matching Ed25519 seed
when signed. The result is the signed envelope XDR and network-bound hash.

Before planning a payment, confirm that both accounts and their trustlines
exist on the selected network, the sender holds spendable units of the exact
asset, the receiver has capacity, any required issuer authorization is
present, and fees and sequence are current. A prepared trustline does not
make a transfer successful, authorize an asset, or fund an account. The
caller must verify results and ledger confirmation independently. No issuer
operations, path payments, wrapped contracts, liquidity pools, muxed accounts,
multi-operation transactions, RPC, automatic trustline activation or
broadcast are supplied by these G-address methods. The separate
[opt-in M-address recipient methods](stellar-muxed-recipients.md) preserve
the routing ID and apply the same holder checks to the base account.

## Public interoperability evidence

The pinned official `@stellar/stellar-sdk@17.5.0` test driver independently
generates six signed public test envelopes (never fund the fixture addresses):
two asset-code sizes, explicit issuer and asset-code case, separate issuers
sharing a code, smallest/largest positive classic amounts or limits, memo-ID
and network binding. It checks the decoded wire asset and operation intent.
The Java suite compares the actual signed XDR and hash to those fixtures;
the original native-payment SDK fixture remains unchanged.

```sh
npm ci --prefix interop/stellar --ignore-scripts --no-audit --no-fund
node interop/stellar/generate-credit-vectors.mjs > /tmp/stellar-credit-vectors.json
cmp src/test/resources/stellar-credit-reference.json /tmp/stellar-credit-vectors.json
./gradlew :test --tests '*Stellar*'
```

The Node oracle is development-only, not a dependency of the wallet JAR.
All fixture accounts, assets, sequence and expiry values are synthetic;
nothing was broadcast. This tests wire/account-signature compatibility,
not an authorized live payment, trustline or settlement.

Protocol references: [Stellar classic assets](https://developers.stellar.org/docs/learn/fundamentals/stellar-data-structures/assets)
and [Stellar payment and ChangeTrust operations](https://developers.stellar.org/docs/learn/fundamentals/transactions/list-of-operations).
