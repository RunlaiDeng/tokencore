# Cardano Conway native-asset payments

The optional `io.github.runlaideng:tokencore-cardano` artifact (Java 11+) now
supports an explicit native-asset transfer in addition to its original
ADA-only signer. Cardano asset identity includes both its 28-byte policy hash
and the 0–32 byte asset name, not just a token's displayed symbol. Quantities
are exact positive integers (unsigned 64-bit on each output), never floating
point. This is the [Conway ledger value format](https://github.com/IntersectMBO/cardano-ledger/blob/master/eras/conway/impl/cddl/data/conway.cddl)
and [native-token model](https://developers.cardano.org/docs/build/native-tokens/overview/).

## Use

Supply one or more independently verified, ordinary unspent key-backed
Shelley UTXOs, including **every** native asset in each input. These UTXOs
must not have an attached datum or reference script. Use one source
payment credential, a reviewed Shelley base or enterprise recipient and a raw
32-byte normal Ed25519 key. No account scanning or HD/extended keys.

```java
import io.github.runlaideng.tokencore.cardano.CardanoAssetPayment;
import io.github.runlaideng.tokencore.cardano.CardanoAssetPayment.*;
import io.github.runlaideng.tokencore.cardano.CardanoAdaPayment.Network;
import java.math.BigInteger;
import java.util.List;
import java.util.Map;

// Variables below come from your independently checked preview environment.
// Supply hex bytes (no 0x prefix), including "" for an empty asset name.
AssetId asset = new AssetId(verifiedPolicyIdHex, verifiedAssetNameHex);
Amount entireUtxoValue = new Amount(verifiedLovelace, verifiedAllAssets);
Input source = new Input(verifiedTxId, verifiedOutputIndex, sender, entireUtxoValue);
Amount payment = new Amount(reviewedRecipientLovelace, Map.of(asset, BigInteger.ONE));
ProtocolParameters current = new ProtocolParameters(
        coinsPerUtxoByte, minFeeA, minFeeB, maxValueSize, maxTxSize);
CardanoAssetPayment transfer = new CardanoAssetPayment(Network.TESTNET,
        List.of(source), sender, recipient, payment, reviewedFee, expirySlot, current);

// The complete remainder can be inspected before signing; null means no change.
Amount change = transfer.getChange();
// Confirm exact recipient ADA, asset, fee, remainder and expiry independently.
var signed = transfer.sign(Network.TESTNET, verifiedSenderSeed);
// signed.getCborHex(), signed.getTransactionId()
```

`verifiedAllAssets` is a map of policy/name IDs to raw quantities, not a token
symbol lookup; use an empty map for a separate ADA-only funding input.
The SDK always returns unused assets (including unrelated tokens) and unused
ADA to the explicit sender address. It only omits change for an exact spend.
If the remainder cannot meet the reviewed minimum ADA, fee, or value/size
constraints, it rejects the transfer instead of consuming funds as extra fees
or dropping assets. Maximum 128 inputs and 64 distinct assets by library
policy; submit a smaller bundle if those or the network limits are exceeded.
Verify the real network and protocol parameters independently each time:
test network address ID zero does not distinguish Preview from Preprod.

## Evidence and boundaries

The pinned test-only [CSL 17.0.0](https://github.com/Emurgo/cardano-serialization-lib)
generator uses public deterministic seeds and fictitious input references.
It independently constructs three transactions: mixed policies and raw binary
names (including empty/32-byte names and uint64 maximum), exact native-asset
spend, and ADA-only change. The Java module verifies complete signed CBOR,
transaction ID, exact witness bytes, network and signer binding, preservation of
all assets, malformed values and the SDK's minimum ADA and linear fee
boundaries. CI regenerates the fixture and verifies the same vectors through
the compiled module JAR, not an imitation signer.

```sh
npm ci --prefix interop/cardano --ignore-scripts
node interop/cardano/generate-vectors.mjs /tmp/cardano-assets.properties
cmp /tmp/cardano-assets.properties cardano/src/test/resources/cardano-asset-payment.properties
./gradlew :cardano:test :cardano:writeAssetInteropClasspath
java --class-path "$(cat cardano/build/interop/asset-classpath.txt)" \
  interop/cardano/VerifyPackaged.java /tmp/cardano-assets.properties
```

These are offline byte-compatibility and validation tests, not a live
transaction or ledger execution. The caller must verify UTXO ownership/value,
network, fees, protocol parameters and slot independently. There is no RPC,
balance/indexer, fee estimation, change selection, broadcast, confirmation,
datum/ref-script input, minting/burning, script spending, multi-key signing,
staking or token-metadata service. Native assets may represent NFTs, but this
does not implement a separate NFT metadata or marketplace API.
