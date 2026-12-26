# Offline EVM transaction review

Use this Java 8 API to show call arguments and a maximum execution charge before
a signing decision. It needs no keys or provider. A matching selector only
identifies an ABI shape. A contract may implement different behavior, and even
an empty-data call may execute code. Confirm the network, contract, accounts
and intended operation independently. Never treat a preview or empty warning
list as authorization, proof of ownership or a simulation result.

## Review an existing type-2 transaction

Use the same `Eip1559Transaction` instance that would be signed. This example
uses public test addresses and raw units. Never fund the example.

```java
import java.math.BigInteger;
import java.util.Map;
import org.consenlabs.tokencore.wallet.transaction.Eip1559Transaction;
import org.consenlabs.tokencore.wallet.transaction.Erc20Transfer;

Eip1559Transaction tx = Erc20Transfer.build(
    BigInteger.valueOf(84532), BigInteger.valueOf(11),
    BigInteger.valueOf(1000000000), BigInteger.valueOf(15000000000L),
    BigInteger.valueOf(66555), "0xABaBaBaBABabABabAbAbABAbABabababaBaBABaB",
    "0xCdCDCdCdcdcdcdCdcDcDCdcDcDCdCdcdCdcDCDcD",
    new BigInteger("9876543210123456789012345678901234567890"));
Map<String, String> preview = tx.review(BigInteger.valueOf(84532),
    "0x2B5AD5c4795c026514f8317c7a215E218DcCD6cF");
// kind = TRANSFER, nonce = 11, maxExecutionFeeWei = 998325000000000
```

This overload reads the transaction's actual fields and returns its `nonce`
and `signingHash` in addition to the fields below. The latter is the
[EIP-1559](https://eips.ethereum.org/EIPS/eip-1559) unsigned payload digest.
The asserted sender is outside the digest. Check the actual signing identity
separately. Review rejects contract creation and nonempty access lists. The
existing signing methods do not enforce this optional review step.

## Review a proposed call

`EvmTransactionReview.review(Map<String, String> fields)` takes a smaller
set of fields before the nonce is known. This map cannot bind a signed
transaction. Use only the exact field names below. If converting JSON, reject
duplicate keys and non-string values before building the map.

| Fields | Accepted values |
| --- | --- |
| `chainId`, `expectedChainId` | Matching positive decimal integers. Select the expected ID independently from a trusted network configuration. Legacy supports uint64 and type 2 supports uint256. |
| `from`, `to` | 20 bytes of `0x`-prefixed ASCII hex. Mixed case must pass [EIP-55](https://eips.ethereum.org/EIPS/eip-55). Uniform case is unchecked. The sender cannot be zero. |
| `valueWei`, `gasLimit` | Unsigned uint256 native value and positive uint64 gas limit. |
| `data` | `0x` followed by 0 to 32,768 bytes of paired ASCII hex digits. |
| `gasPriceWei` | Legacy uint256 gas price. Omit both type-2 fields. |
| `maxFeePerGasWei`, `maxPriorityFeePerGasWei` | Type-2 uint256 fee cap and priority fee. Both required when omitting legacy gas price. Priority must fit within the cap. |

Use ASCII decimal strings without signs, whitespace or leading zeros, except
`"0"` itself. Invalid input throws `IllegalArgumentException`. Unknown fields,
including blob fees, access lists, nonce and authorization lists, are rejected.
Do not strip unsupported fields to obtain a partial preview.

The immutable result contains `chainId`, checksummed `from` and `to`, `valueWei`,
`gasLimit`, `feeModel` (`LEGACY` or `EIP1559`), the applicable fee inputs,
`kind`, `selector` (first four bytes or shorter prefix), `dataBytes`,
`dataHash` (Keccak-256 of the full calldata), `warnings` and two wei totals.
All fields are strings. `maxExecutionFeeWei` equals gas limit times gas price
or fee cap. `maxTotalWei` adds only the attached native value. Totals exceeding
uint256 are rejected. These figures exclude token movements, L1 data fees
and any other chain-specific fees. They do not estimate gas or check balances.

## Call shapes

Recognized [ABI](https://docs.soliditylang.org/en/latest/abi-spec.html) shapes
require exact lengths, correctly padded address and integer fields, canonical
booleans, and exact offsets, lengths and zero padding for trailing bytes.
Malformed recognized calls throw. Other selectors remain `UNKNOWN` and never
inherit a transfer description. Token amounts are raw integers with no
assumptions about decimals, symbols or token registry membership.

| Selector | Kind | Additional fields |
| --- | --- | --- |
| Empty calldata | `NATIVE_TRANSFER` | `recipient` equals `to` |
| `0xa9059cbb` | `TRANSFER` | `recipient`, `amount` |
| `0x095ea7b3` | `APPROVE` | `spender`, `amountOrTokenId` |
| `0x23b872dd` | `TRANSFER_FROM` | `owner`, `recipient`, `amountOrTokenId` |
| `0xa22cb465` | `SET_APPROVAL_FOR_ALL` | `spender`, `approved` as `true` or `false` |
| `0x42842e0e`, `0xb88d4fde` | `SAFE_TRANSFER_721` | `owner`, `recipient`, `tokenId`, plus `extraDataBytes` for the bytes overload |
| `0xf242432a` | `SAFE_TRANSFER_1155` | `owner`, `recipient`, `tokenId`, `amount`, `extraDataBytes` |
| `0xd505accf` | `PERMIT` | `owner`, `spender`, `amount`, `deadline` |
| `0x87517c45` | `PERMIT2_APPROVE` | `token`, `spender`, uint160 `amount`, uint48 `expiration` |

## Warning codes

Split a nonempty `warnings` string on commas. Display unknown codes too.

- `UNVERIFIED_CONTRACT` applies to every nonempty payload. `UNKNOWN_CALL`
  marks unrecognized payloads including short ones. `EXTRA_DATA` marks
  opaque receiver data on an NFT transfer.
- `AMBIGUOUS_ASSET` means [ERC-20](https://eips.ethereum.org/EIPS/eip-20)
  and [ERC-721](https://eips.ethereum.org/EIPS/eip-721) share that selector.
  Zero can mean token ID zero, so never infer revocation from this word alone.
- `APPROVAL` marks a possible allowance or token permission change.
  `UNLIMITED_APPROVAL` highlights the maximum uint256 or, for
  [Permit2-style on-chain approval](https://docs.uniswap.org/contracts/permit2/reference/allowance-transfer),
  maximum uint160. An expiration may still apply. Other large limits can also
  confer significant spending power. `OPERATOR_APPROVAL` indicates the
  true flag in an ERC-721 or [ERC-1155](https://eips.ethereum.org/EIPS/eip-1155)
  operator grant.
- `PERMIT_SIGNATURE` identifies [ERC-2612](https://eips.ethereum.org/EIPS/eip-2612)
  calldata. The signature, nonce and time validity are unverified. Treat
  permit calldata as sensitive. Keep the review local, avoid logging it and
  never submit an active permit to an untrusted service.
- `OWNER_DIFFERS_FROM_SENDER` highlights a distinct owner or delegated transfer.
  `NATIVE_VALUE_WITH_DATA` highlights native value attached to calldata.
- `ZERO_ADDRESS` and `BURN_ADDRESS` flag the zero address and the conventional
  20-byte address ending in `dead` with all prior bytes zero. `ZERO_AMOUNT`
  marks a zero native transfer or zero explicit amount.
- `ZERO_FEE_CAP` and `BELOW_BASE_GAS` flag a zero price cap or gas below
  21,000. The check does not establish sufficient gas for a transaction.

Run the SDK tests with `./gradlew :test --tests '*EvmTransactionReviewTest'`.
The [ethers comparison](../interop/evm/verify-review.mjs) also checks calldata
and signing hashes independently against the packaged JAR.
