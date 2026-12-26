# TON public address formatting

`TonPublicAddress` is a Java 8 core API for offline
[TEP-2 raw and user-friendly formatting](https://docs.ton.org/foundations/addresses/formats)
of 256-bit standard internal addresses on basechain (0) and masterchain (-1).
It does not widen the existing optional TON module's basechain wallet paths.

```java
String friendly = "Ef9Tj6fMJP-OqhAdhKXxq36DL-HYSzCc3-9O6UNzqsgPfYFX";
TonPublicAddress.Friendly decoded = TonPublicAddress.decodeFriendly(friendly);
String raw = decoded.toRaw(); // -1:538fa7cc24ff8eaa101d84a5f1ab7e832fe1d84b309cdfef4ee94373aac80f7d
String sameAddress = decoded.toFriendly(true); // base64url; both flags preserved
```

Use `normalizeRaw` to validate and canonicalize raw text. For raw-to-friendly
conversion, `encodeFriendly(raw, bounceable, testOnly, urlSafe)` requires every
flag to be set explicitly. `toRaw` omits flags because raw text cannot express
them. Keep the decoded object when retaining the test-only and bounceable
flags matters.

Both complete base64 alphabets and all four TEP-2 tags are supported. The
CRC-16 detects corrupt text, not account existence, network state, or transfer
eligibility. No address lookup, signing, transaction construction or Wallet
route is provided by this API.

Tests include the [TON Fift §6.2 masterchain example](https://docs.ton.org/fiftbase.pdf#page=54),
the four published basechain variants, three independently encoded masterchain
flag variants and invalid workchain/tag/CRC inputs. The separate packaged
Maven consumer performs the published masterchain round trip.
