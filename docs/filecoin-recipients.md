# Filecoin native and FEVM recipient payments

The core Filecoin signer now accepts additional recipient formats while
retaining its protocol-1 secp256k1 sender and the original f1 → f1 bytes.
Decimals are not converted: all amounts and fee terms use attoFIL;
gas limit uses native Filecoin units, not Ethereum gas.

## Native protocol-3 recipient

Use the existing `FileTransaction` constructor and supply the canonical
`f3` or `t3` recipient address. It checks the exact base32 spelling, 48-byte
public-key payload, BLAKE2b-32 checksum, and same sender network prefix. The
native message retains method 0 and empty parameters. This validates address
format, not proof of possession of the BLS key or availability of the account.

## FEVM-native value payment

[Filecoin's exchange integration guide](https://docs.filecoin.io/reference/exchanges/exchange-integration)
warns that using method 0 to pay an EVM recipient can bypass the receiver's
smart-contract logic. The explicit FEVM factory always selects InvokeEVM
(3844450837) as defined by [FIP-0054](https://github.com/filecoin-project/FIPs/blob/master/FIPS/fip-0054.md)
and uses empty parameters, matching
[Lotus `send`'s native-to-0x empty-call behavior](https://github.com/filecoin-project/lotus/blob/master/cli/send.go).
The original constructor fails if given an FEVM address, so it cannot
accidentally build a bare value send to that class.

```java
import org.consenlabs.tokencore.wallet.address.FilecoinEvmAddress;
import org.consenlabs.tokencore.wallet.address.FilecoinEvmAddress.Network;
import org.consenlabs.tokencore.wallet.transaction.FileTransaction;

// Inputs reviewed on the intended Filecoin test network (not Ethereum):
FilecoinEvmAddress target = FilecoinEvmAddress.fromEthereumAddress(
        Network.TEST_NETWORK, reviewed0xAddress);
// Or parse an explicitly verified canonical delegated address with
// FilecoinEvmAddress.fromFilecoinAddress(Network.TEST_NETWORK, reviewedT410f).
String verifiedRecipient = target.toFilecoinAddress();
FileTransaction transfer = FileTransaction.toEvmRecipient(
        verifiedT1Sender, target, amountAttoFil, nonce, nativeGasLimit,
        gasFeeCapAttoFil, gasPremiumAttoFil);
// Review target, exact FIL amount and method before signing.
long method = transfer.getMethod(); // 3844450837L, not 0.
byte[] unsignedCbor = transfer.encodeUnsigned();
String unsignedCid = transfer.unsignedMessageCid();
// Signature Data is the returned base64 RSV, not a signed envelope.
// TxSignResult.getTxHash is the signing digest, not a signed-message CID.
var signature = transfer.sign(verifiedSenderKey);
```

The address type represents exactly namespace 10, 20-byte EVM subaddresses
from [FIP-0048](https://github.com/filecoin-project/FIPs/blob/master/FIPS/fip-0048.md)
and [FIP-0055](https://github.com/filecoin-project/FIPs/blob/master/FIPS/fip-0055.md).
Conversion returns the canonical Filecoin spelling and EIP-55 Ethereum
spelling; a mixed-case input must have a valid EIP-55 checksum. The
checksum covers binary protocol and namespace, so a different address class
is not interchangeable. This payment-recipient profile rejects zero and
known reserved precompile ranges, masked actor IDs (0xff with eleven zero
bytes then the actor ID), other f4 namespaces, wrong length and network-prefix
mismatch. It does not resolve account IDs into delegated addresses.

**Important boundaries:** An Ethereum-format address does not select the
Filecoin network or identify the receiver's intended chain. The f/t prefix is
not a cryptographic network ID; native message bytes will match for identical
addresses on two prefixes, and there are multiple test networks. Independently
verify the real target, recipient's intended network, account/contract,
available balance, nonce and native gas estimates using a trusted Filecoin
node. InvokeEVM can execute contract receiver code even without calldata;
verify the expected execution result before authorization. If enclosing a
signature in Lotus RPC JSON, keep the exact signed message, including
`Method` and empty `Params`; never substitute method 0. This is an offline
signing API and address format check, not a cross-chain bridge or a live
payment system. No BLS sender signatures, delegated Ethereum sender
signatures, arbitrary calldata, ID or actor transfers, gas estimation,
broadcast or settlement tracking. No claim of live network execution.

## Independent interoperability evidence

The pinned [iso-filecoin](https://github.com/hugomrdias/filecoin/tree/main/packages/iso-filecoin)
7.4.8 test-only SDK (used by the Filecoin MetaMask Snap and Ledger Live)
generates f3 and f410f/t410f recipients, then signs four deterministic
message fixtures on both address-prefix variants without RPC. Tests compare
the full unsigned CBOR, CID, signing digest and base64 RSV with those fixtures.
The independent generator additionally produces checksum-valid reserved and
wrong-length delegated addresses that payment decoding must reject. The
GitHub build regenerates fixtures from the exact npm lock and exercises the
actual packaged Java JAR through its public APIs; the old native
protocol-1 signing fixture remains unchanged.

```sh
npm ci --prefix interop/filecoin --ignore-scripts
node interop/filecoin/generate-vectors.mjs /tmp/filecoin-recipient-vectors.properties
cmp src/test/resources/filecoin/recipient-vectors.properties /tmp/filecoin-recipient-vectors.properties
./gradlew test writeFilecoinInteropClasspath
java --class-path "$(cat build/interop/filecoin-classpath.txt)" \
  interop/filecoin/VerifyPackaged.java /tmp/filecoin-recipient-vectors.properties
```
