# RC27 Osmosis Testnet CosmWasm/CW20 address and message evidence — 2026-12-23

**Independent research evidence, not network payment acceptance or a release.** This is a dated public testnet observation and a separate, purely local codec comparison against the frozen Tokencore 3.0.0-rc.27 publication. No change to the master commit or RC27 Maven/JAR artifact is made.

## Exact tested publication

- Master source commit [`3188d29b8d3eeaa7f93685699a22ba66eedff1e3`](https://github.com/RunlaiDeng/tokencore/commit/3188d29b8d3eeaa7f93685699a22ba66eedff1e3).
- [Master Actions run 51444247718](https://github.com/RunlaiDeng/tokencore/actions/runs/51444247718), [CI candidate artifact 17709307177](https://github.com/RunlaiDeng/tokencore/actions/runs/51444247718/artifacts/17709307177). This is not a stable GitHub Release.
- Outer ZIP SHA-256 `e63d11a9749fdde71ed8438a3e5fe4b0860aad3053188732377912377fdcfb45`. Maven-layout ZIP SHA-256 `522a8ed5258f8121225895bf4e9541e20a4710033158d5b9c43348185fb7b4d2`.
- Actual `tokencore-3.0.0-rc.27.jar` used by the Java probe: SHA-256 `a0dcb23f6d8327512cf37037fe34b733d32c83fc74e8b67599d8b21f39b8b783`; extracted from the exact verified outer archive, checked against SOURCE_COMMIT and manifest, and loaded from that JAR rather than rebuilt classes.

No keys, user accounts, real asset balance, mint, contract deployment, signed payload, transaction body, transfer, broadcast or network mutation were created or queried. Only public protocol metadata and a public CosmWasm contract's address/code metadata were queried. The two locally encoded CW20 messages used entirely fabricated addresses and quantities, independent of the public pool. No actual fee or sequence was estimated.

## Actual Osmosis testnet network and deployed address

The official [Osmosis endpoints guide](https://docs.osmosis.zone/integrate/endpoints/) and [Beaker configuration](https://docs.osmosis.zone/build/cosmwasm/beaker/config/) specify `https://rpc.testnet.osmosis.zone` and `https://lcd.testnet.osmosis.zone` for `osmo-test-5`. The [Cosmos Chain Registry's Osmosis Testnet chain metadata](https://github.com/cosmos/chain-registry/blob/master/testnets/osmosistestnet/chain.json) specifies ordinary secp256k1 accounts, Bech32 HRP `osmo` and fee denomination `uosmo`. The [Cosmos SDK node query schema](https://github.com/cosmos/cosmos-sdk/blob/main/proto/cosmos/base/tendermint/v1beta1/query.proto), [Osmosis CosmWasm pool query schema](https://github.com/osmosis-labs/osmosis/blob/main/proto/osmosis/cosmwasmpool/v1beta1/query.proto) and [wasmd public queries](https://github.com/CosmWasm/wasmd/blob/main/proto/cosmwasm/wasm/v1/query.proto) describe the read routes.

All observations were made by direct HTTP GET on 2026-12-23 UTC, at the listed public endpoints. Result times are request initiation times; the endpoint may reflect a nearby later block. We did not request a common fixed block-height proof, and the responses did not include an x-cosmos-block-height header.

| UTC request time | Public GET route | Actual observed result |
|---|---|---|
| 22:51:12.028091 | LCD `/cosmos/base/tendermint/v1beta1/node_info` | HTTP 200, network `osmo-test-5`, osmosisd 33.0.0, SDK `v0.50.14-v30-osmo` |
| 22:51:12.029354 | RPC `/status` | HTTP 200, network `osmo-test-5`, `catching_up:false`, latest block height 84903198, block time 22:51:17.204966937 UTC, hash `A2BBFA90D886609765BC1D48D8353E7A3171A276C8DB6674C77C6AB0279FF115` |
| 22:51:12.030433 | LCD `/cosmwasm/wasm/v1/params` | **HTTP 501**, code 12, "Not Implemented". Wasm module parameter query **not verified**, no retry or inference about permissions. |
| 22:51:12.031133 | LCD `/osmosis/cosmwasmpool/v1beta1/pools?pagination.limit=1` | HTTP 200, public pool ID 86, type `/osmosis.cosmwasmpool.v1beta1.CosmWasmPool`, code ID 3084, contract address below |
| 22:51:45.448002 | LCD `/cosmwasm/wasm/v1/contract/{address}` | HTTP 200; same address and code ID 3084 confirmed by the actual wasm contract-info route |

The publicly observed pool contract address is:

```
osmo1rfnpdq7tjr2vqvjans700vjzyqtvhwxzpezr8futf0ycvsggd9ys8keh4y
```

Independent CosmJS 0.39.0 Bech32 decoding identified HRP `osmo` and a 32-byte payload. Actual frozen RC27's `CosmosAddressCreator.decodeContractAddress` returned the identical 32 bytes. The separate ordinary account entry point `decodeAddress` correctly rejected this address as not a 20-byte account. This is actual public CosmWasm address-class evidence, not a claim the observed pool implements CW20. No token_info, balance, transfer or arbitrary contract execution query was sent to this pool. No CW20 contract's deployment or execution was established.

## Separate synthetic CW20 codec comparison

The frozen bounded API's scope is documented in [cosmos-cw20.md at the tested commit](https://github.com/RunlaiDeng/tokencore/blob/3188d29b8d3eeaa7f93685699a22ba66eedff1e3/docs/cosmos-cw20.md). The standard transfer schema is described by the [CW20 Rust message definition](https://github.com/CosmWasm/cw-plus/blob/main/packages/cw20/src/msg.rs), and the message wire fields by the [wasmd protobuf transaction schema](https://github.com/CosmWasm/wasmd/blob/main/proto/cosmwasm/wasm/v1/tx.proto).

An independent pinned JavaScript oracle, `@cosmjs/encoding@0.39.0` and `cosmjs-types@0.11.0` from the existing RC27 lock, produced two new cases using the observed `osmo` HRP and chain ID `osmo-test-5`. All synthetic sender, recipient and contract IDs are arbitrary public bytes derived from labels, with no keypairs or known on-chain accounts. The actual deployed pool was not the target of either case.

| Synthetic contract class | Positive raw CW20 Uint128 amount | Actual Java JSON | Actual Java raw MsgExecuteContract value | Attached native funds |
|---|---:|---|---|---|
| Canonical 32-byte | 9007199254740993 (above JS safe integer) | Exact match | Exact match | None |
| Legacy 20-byte | 340282366920938463463374607431768211455 (uint128 max) | Exact match | Exact match | None |

Only the RC27 `CosmosCw20Transfer.encodeExecuteJson()` and `encodeMessage()` paths were exercised on the fabricated inputs. The independent oracle encoded the standalone protobuf value and decoded it to ensure sender/contract/transfer JSON and an empty funds array. The Java output was byte-identical. There is **no enclosing TxBody, Any, AuthInfo, SignDoc, TxRaw, signature, RPC simulation or broadcast**. The constructor's fee denomination, sequence/account and gas arguments were local dummy values, not an observed or usable network fee quote.

For both cases the actual Java constructor separately rejected each of seven invalid inputs: zero amount, negative amount, one-above-uint128 maximum, 32-byte recipient instead of ordinary account, 24-byte contract payload, wrong-HRP contract and contract equal to sender. Fourteen expected rejections; no invalid input was accepted. The 32-byte public pool address was used only as a negative recipient-length validation, rejected before any message was encoded. No message was made targeting the real pool.

The process exited 0 and printed:

```
PASS observed osmo-test-5 CosmWasm 32-byte pool address matches independent decode; rejected as ordinary account; 2 synthetic CW20 transfer JSON and MsgExecuteContract values exactly match CosmJS (no native funds). 14 invalid inputs rejected.
Only unsigned protobuf message values; no TxBody, no keys, no signature, no broadcast.
```

## Evidence integrity and limits

| Archived evidence | SHA-256 |
|---|---|
| [osmosis-selected-evidence.json](osmosis-selected-evidence.json) | `cc23cb21310be2c7cea42ea413c116a5e5fccaeaf294435ab92d12df7a674b3c` |
| [cosmjs-readonly-vectors.json](cosmjs-readonly-vectors.json) | `872f0aad325a4c567bf33dd3b3368b898de0a5ee5ef617fff66cc451bb691edf` |
| [local-message-result.txt](local-message-result.txt) | `2684cc6f316dbcfe225338b65c6e55b3d2b9f10ba61ca84a16f5ef437c10cdc0` |

The public network evidence file explicitly projects only relevant fields; unrelated node identity, counters, app dependencies, pool initialization data and contract creator/admin were omitted. The complete public responses are locally retained: SHA-256 of original `osmosis-public-reads.json` is `e69b2087af0b28021c0fbbd9be6e11c7e85b9236e1f71ff5a836aa5cbdf1aac4` and original `contract-info-evidence.json` is `85b80fcfa051b29e183810e0ba6c06a9b99a504c952a3a7dfcf9158bc0a261b4`. The independent fixture JSON and Java stdout were archived byte-for-byte.

**Result:** no material discrepancy in actual public CosmWasm address validation or the separate synthetic CW20 JSON/message codec test. The wasm params endpoint returned an explicit 501 and remains unverified. This is not proof a particular contract implements CW20, testnet transfer acceptance, settlement, actual fees, confirmations, or production security. No stable release or master change. Real contract checks, private-key custody, full network lifecycle and independent audit remain separate gates.
