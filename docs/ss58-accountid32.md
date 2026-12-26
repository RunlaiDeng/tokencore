# Offline SS58 AccountId32 format

`Ss58AccountId32` is a Java 8-compatible format codec for *public* 32-byte account
identifiers. The caller supplies the expected format number on both encode and
decode. For example, Kusama text uses prefix 2 and generic Substrate text uses
42. Supported numeric prefixes are 0–16383, excluding reserved 46 and 47.

```java
import org.consenlabs.tokencore.wallet.address.Ss58AccountId32;

byte[] account = Ss58AccountId32.decode(2, "HNZata7iMYWmk5RvZRTiAsSDhV8366zq2YGb3tLH5Upf74F");
String generic = Ss58AccountId32.encode(42, account);
```

This operation changes the displayed representation of the same bytes. It
does not verify which chain an account uses, account existence, ownership, or
ability to receive funds. A caller must choose the expected format independently.
Short indices, 33-byte addresses and other address families are out of scope.
No signer, transaction path, RPC or Wallet route is enabled. The legacy
`PolkadotSs58AddressCreator` remains unchanged and accepts only prefix 0.

Reference: [Substrate SS58 address format](https://github.com/polkadot-developers/substrate-docs/blob/main/content/md/en/docs/reference/address-formats.md).
Positive and malformed fixtures are pinned to the published
[Polkadot-JS encoding](https://github.com/polkadot-js/common/blob/9281daa14c2c2a41708c3489de8770a064525577/packages/util-crypto/src/address/encode.spec.ts)
and [decoding](https://github.com/polkadot-js/common/blob/9281daa14c2c2a41708c3489de8770a064525577/packages/util-crypto/src/address/decode.spec.ts)
vectors. The independent package consumer verifies a Kusama/Substrate
conversion with the selected published addresses.
