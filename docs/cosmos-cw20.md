# Standard CosmWasm CW20 payments

The Cosmos SDK core now offers the bounded `CosmosCw20Transfer` builder
alongside its existing bank and classic ICS-20 routes. It supports one
standard [CW20 Transfer](https://github.com/CosmWasm/cw-plus/tree/main/packages/cw20)
to a previously identified CW20 contract and a standard secp256k1 account
recipient, not an arbitrary smart-contract call. The exact
[MsgExecuteContract protobuf](https://github.com/CosmWasm/wasmd/blob/main/proto/cosmwasm/wasm/v1/tx.proto)
contains the sender, contract, and fixed JSON transfer message, with **no
native funds** attached. The native transaction fee remains explicit.
All positive token units are integer Uint128 strings, not display decimals.

## Example

```java
import org.consenlabs.tokencore.wallet.transaction.CosmosCw20Transfer;

// Variables come from your independently reviewed chain, account, recipient
// and deployed CW20 contract. Raw units, not a decimal human display amount.
CosmosCw20Transfer payment = new CosmosCw20Transfer(
        prefix, actualConsensusChainId, sender, verifiedTokenContract, recipient,
        rawTokenUnits, nativeFeeDenom, nativeFee, accountNumber, sequence, gas,
        memo, timeoutHeight);
String target = payment.getTokenContract();
byte[] reviewedMessage = payment.encodeMessage(); // unsigned protobuf value
// Review chain, verified contract, recipient, units, fee and expiry before signing.
var signed = payment.sign(actualConsensusChainId, raw32ByteSenderKey);
String base64TxRaw = signed.getSignedTx();
String uppercaseTxHash = signed.getTxHash();
```

- Same configured canonical lowercase Bech32 prefix, checksum and zero
  padding. Contracts may have a 20-byte legacy or 32-byte modern payload
  (see [ADR-028](https://github.com/cosmos/cosmos-sdk/blob/main/docs/architecture/adr-028-public-key-addresses.md)).
  This method distinguishes payload formats, not who controls or what code
  runs at an address. Ordinary signer and recipient must have standard
  20-byte account IDs; 32-byte contract-shaped recipients, sender/contract
  or contract/recipient identity collisions and malformed addresses fail.
- Exact positive raw units from 1 through 2^128−1. The maximum fixture
  tests serialization only; an actual balance may be much smaller.
  Consensus chain ID, fee, account number, sequence, gas and timeout
  height are explicit, with the same direct-signing bounds as bank sends.
- Verify the deployed CW20 contract's current implementation, token
  identity/decimal convention, intended recipient account and balance;
  a valid address alone does not prove it implements CW20 or that a transfer
  succeeded. Bech32 prefix can be shared by different chains; the exact
  consensus chain ID is signed and must match the independent source.

The only supported execution is plain CW20 Transfer with no attached
bank funds, not `Send` hooks to receiving contracts, arbitrary Wasm messages,
allowances/TransferFrom, mint/burn, generic NFT contracts, Ethermint account
signing, other key schemes, or IBC forwarding of CW20 tokens. No RPC, contract
discovery, gas estimation, live broadcast, execution or settlement tracking.

## Independently verified wire format

Pinned CosmJS 0.39.0 and cosmjs-types 0.11.0 independently generate three
complete signed transactions with fabricated contracts and public test keys.
They cover both contract-address lengths, Uint128 maximum,
uint64 account/sequence/timeout boundaries, UTF-8 memo and empty fee.
A checksum-correct address with nonzero padding is also independently
generated and rejected. The actual Java core JAR is tested for identical
serialized bytes, message payload, transaction hash and independent signature
verification; the SDK independently decodes all fields and confirms changing
chain ID, token units or contract invalidates the signature.

```sh
npm ci --prefix interop/cosmos --ignore-scripts
node interop/cosmos/generate-vectors.mjs /tmp/cw20-vectors.json
cmp src/test/resources/cosmos-cw20/vector.json /tmp/cw20-vectors.json
./gradlew test writeCosmosInteropClasspath
java --class-path "$(cat build/interop/cosmos-classpath.txt)" interop/cosmos/VerifyPackaged.java /tmp/cw20-vectors.json > /tmp/cw20-candidate.json
node interop/cosmos/verify-candidate.mjs /tmp/cw20-vectors.json /tmp/cw20-candidate.json
```

This is independent SDK byte and signature evidence, not contract execution
or on-chain receipt. Use an audited/verified compatible token contract and
validate the network's execution and confirmation behavior before enabling
a payment backend.
