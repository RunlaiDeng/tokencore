# Receive address review

Use `ReceiveAddressReview.review` to check a **public** destination in a
network context chosen independently by the caller. The Java 8 API runs
offline. It has no key, RPC, signing or coin-selection parameters.

```java
import java.util.HashMap;
import java.util.Map;
import org.consenlabs.tokencore.wallet.address.ReceiveAddressReview;

Map<String, String> request = new HashMap<>();
request.put("family", "XRP");
request.put("network", "MAINNET");
request.put("address", "X7CVZEg12VpRRQC7Q4haXEkEtncrsp3zAArbDLm7cg8Ntfr");
Map<String, String> result = ReceiveAddressReview.review(request);
// format = XRP_X_ADDRESS, destinationTag = "0"
// classicAddress = rhCbJaTnphB8wuYDT6ksStRPZ1oNEAw8A9
```

This public test vector has an explicit zero tag. Never send funds to test
vectors. A missing tag has **no** `destinationTag` field. Treat all routing
numbers as decimal strings, including the largest uint64 Stellar muxed ID.

## Input and output

The three fields above are required. Field names and network selectors are
case sensitive. Values consist of visible, non-space ASCII characters with
length limits of 16 for `family`, 78 for `network` and 128 for `address`.
Unsupported inputs, unknown fields, malformed checksums and profile mismatches
throw `IllegalArgumentException`. The API neither trims nor repairs input.

Every successful result is an immutable string map with `family`, `network`,
canonical `address`, `format` and `warnings`. Display the full address and any
routing fields together. Using only the underlying account can lose delivery
instructions.

| Family | Explicit network | Format and additional fields |
| --- | --- | --- |
| `BITCOIN` | `MAINNET`, `TESTNET_OR_SIGNET`, `REGTEST` | [Witness](bitcoin-witness-addresses.md) `P2WPKH`, `P2WSH` or `P2TR`, lowercase. Other witness programs and Base58 are outside this profile. |
| `BCH` | `MAINNET`, `TESTNET`, `REGTEST` | [CashAddress](bitcoin-cash-native.md) `P2PKH`, `P2SH20` or `P2SH32`, lowercase with mandatory prefix. |
| `TON` | `MAINNET`, `TESTNET` | [TON_FRIENDLY](ton-public-address.md) in Base64url, plus `rawAddress`, `bounceable` and `testOnly`. This profile requires test-only flags on testnet and rejects them on mainnet. Raw input cannot carry the flags. |
| `EVM` | Positive decimal uint256 chain ID | `EVM` with a lowercase `0x` prefix and [ERC-55](https://eips.ethereum.org/EIPS/eip-55) case. This profile excludes chain-specific checksum schemes. |
| `XDC` | `50` (mainnet), `51` (Apothem) | [XDC](xdc-address-format.md) with `xdc` prefix plus `evmAddress`. Accepts either `xdc` or `0x` and applies the same ERC-55 spelling check to the body. |
| `SS58` | Decimal format number 0–16383 except 46 and 47 | [SS58_ACCOUNT_ID32](ss58-accountid32.md), with the exact expected prefix. |
| `XRP` | `MAINNET`, `TEST_NETWORK` | `XRP_CLASSIC` or [XRP_X_ADDRESS](xrp-x-address.md). X-addresses include `classicAddress` and, when present, `destinationTag`. |
| `STELLAR` | `MAINNET`, `TESTNET` | `STELLAR_G` or [STELLAR_M](stellar-muxed-recipients.md). M-addresses include `baseAccount` and `muxedId`. |
| `SOLANA` | `MAINNET`, `TESTNET`, `DEVNET` | `BASE58_32`, a canonical public account address. This check cannot distinguish a user account from a program, mint or token account. |

Decimal selectors use no sign or leading zeros. A chain ID or prefix selects
a format context only. The API does not look up a chain registry or enable a
backend route.

## Interpreting warnings

Parse `warnings` as comma-separated codes. An empty string only means no
profile-specific warnings were raised. Always verify the recipient and chain
independently. Offline syntax checks cannot establish account existence,
control, finality, payment eligibility or token compatibility.

| Code | Review action |
| --- | --- |
| `NETWORK_NOT_ENCODED` | Confirm the destination network separately. Address bytes do not encode the supplied network. |
| `SHARED_NETWORK_PREFIX` | Confirm the precise network. Bitcoin testnet and signet share a prefix, XRPL test networks share another and an SS58 format is not a unique chain ID. |
| `UNIFORM_CASE` | Review the original EVM or XDC text. Uniform case is accepted without requiring a checksum, even if the canonical output happens to match it. Invalid mixed case is always rejected. |
| `ZERO_ADDRESS` | The supplied EVM or XDC address is all zero. Stop and confirm the intended recipient. |
| `CHECK_DESTINATION_TAG` | Ask the recipient whether an XRPL destination tag is required. |
| `CHECK_MEMO` | Confirm any required Stellar memo before using a G-address. |
| `NO_CHECKSUM` | Compare the entire Solana address with an independent copy. Base58 alone cannot detect all typing errors. |
| `SYSTEM_PROGRAM` | The Solana address names the system program. Do not treat it as a personal receiving address. |

Run the format fixtures with
`./gradlew :test --tests '*ReceiveAddressReviewTest'`.
