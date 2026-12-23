# RC27 public testnet read-only evidence — 2026-12-23

**Research record only.** This archive describes completed, isolated read-only checks against the frozen Tokencore 3.0.0-rc.27 publication. The research branch adds documentation and evidence only. It does not supersede the master commit or change the publication coordinate, source, release metadata or artifacts.

## Exact tested publication

- Master source commit: [`3188d29b8d3eeaa7f93685699a22ba66eedff1e3`](https://github.com/RunlaiDeng/tokencore/commit/3188d29b8d3eeaa7f93685699a22ba66eedff1e3)
- [Master GitHub Actions run 51444247718](https://github.com/RunlaiDeng/tokencore/actions/runs/51444247718), [candidate artifact 17709307177](https://github.com/RunlaiDeng/tokencore/actions/runs/51444247718/artifacts/17709307177). This is a CI artifact, not a stable GitHub Release. The artifact's download availability is subject to its retention policy.
- Downloaded outer ZIP SHA-256: `e63d11a9749fdde71ed8438a3e5fe4b0860aad3053188732377912377fdcfb45`. All 23 SHA256SUMS entries and the exact SOURCE_COMMIT were verified against the downloaded archive. The Maven archive SHA-256 was `522a8ed5258f8121225895bf4e9541e20a4710033158d5b9c43348185fb7b4d2`.
- The two local probes loaded the following **actual published candidate JARs** extracted from that archive, not rebuilt classes. Their bytes were checked against the artifact manifest and code-source paths checked at runtime.

| Actual candidate JAR | SHA-256 |
|---|---|
| `tokencore-3.0.0-rc.27.jar` | `a0dcb23f6d8327512cf37037fe34b733d32c83fc74e8b67599d8b21f39b8b783` |
| `tokencore-cardano-3.0.0-rc.27.jar` | `c36148c3ed1a2415b061362422d55098af25f146d4619775c9d2118c26883618` |

All public test inputs were arbitrary synthetic values; no private key, wallet, funded account, real UTXO or asset was used. No faucet, account creation, transaction body, signed payload, broadcast, balance transfer or production state change was generated. No secrets or personal information were transmitted. The checks below do not certify chain settlement or complete 3.0 acceptance.

## 1. Filecoin Calibration — live Lotus address conversion

**Observation window:** 2026-12-23 22:07:39–22:08:42 UTC. The public GLIF RPC listed by the [Filecoin project Calibration testnet documentation](https://github.com/filecoin-project/testnet-calibration) was used: `https://api.calibration.node.glif.io/rpc/v1`. Read permissions and method signatures are documented in the [Lotus FullNode API](https://github.com/filecoin-project/lotus/blob/master/api/api_full.go) and [Filecoin JSON-RPC reference](https://docs.filecoin.io/reference/json-rpc/eth). [FIP-0054](https://github.com/filecoin-project/FIPs/blob/master/FIPS/fip-0054.md) specifies the Calibration chain ID.

Read-only JSON-RPC observations (returned results, not assumed constants):

| UTC request time | Method | Response |
|---|---|---|
| 22:07:39.183507 | `eth_chainId` | `0x4cb2f` (314159) |
| 22:07:51.119404 | `eth_blockNumber` | `0x427f14` (4357908) |
| 22:07:56.472815 | `Filecoin.StateNetworkName` | `calibrationnet` |

The independent remote Lotus implementation was compared with the frozen Java `org.consenlabs.tokencore.wallet.address.FilecoinEvmAddress` API. Two new arbitrary public 20-byte inputs, including a leading-zero byte, were converted on both sides. The resulting native address strings **matched exactly**. The node's reverse conversion with explicit `finalized` returned the original exact bytes, which also matched the Java decoder.

| Arbitrary public 0x input | Identical Java/Lotus test-network address | Forward/reverse RPC request UTC |
|---|---|---|
| `0x81a2b3c4d5e6f70123456789abcdef9876543210` | `t410fqgrlhrgv433qci2fm6e2xtpptb3fimqq3yns2oq` | 22:08:08 / 22:08:12 |
| `0x00f00102030405060708090a0b0c0d0e0f101112` | `t410fadyacaqdaqcqmbyibefawdanbyhraeiszu7gn3y` | 22:08:23 / 22:08:27 |

Forward request method `Filecoin.EthAddressToFilecoinAddress`, params `["0x…"]`. Reverse method `Filecoin.FilecoinAddressToEthAddress`, params `["t410f…", "finalized"]`. This was a pure address codec query, not an account lookup or payment. The Java API also rejected the wrong main/test prefix and unnecessary Base32 padding, produced canonical EIP-55 presentation, and returned the protocol/namespace bytes `040a` followed by the 20-byte payload.

One additional boundary probe used `0xff0000000000000000000000fffffffffffffffe`. Java rejected it as a masked ID rather than an ordinary FEVM recipient. The remote API returned explicit error code 1, "IDs must be less than 2^63" (22:08:42.798225 UTC). This **is not** a successful protocol-0 conversion and the raw result log's optional masked-ID comparison was reported unavailable; the raw response preserves the actual rejection.

**Result:** two independent successful forward and two successful reverse remote matches, with local wrong-network/noncanonical rejection. No Filecoin BLS account activation, InvokeEVM execution, fee estimation, signed transaction, receipt, or settlement was tested here.

Original query payloads, responses, UTC times and local JAR output are preserved verbatim in [filecoin-calibration-response-log.json](filecoin-calibration-response-log.json); the actual probe stdout is [filecoin-calibration-result.txt](filecoin-calibration-result.txt).

## 2. Cardano Preprod — current network parameters and independent output floor

**Observation window:** 2026-12-23 22:09:01–22:09:17 UTC. The [Cardano Developer Portal](https://developers.cardano.org/docs/get-started/koios/) documents the publicly accessible, community-run Koios API; [Cardano network documentation](https://developers.cardano.org/docs/get-started/testnets-and-devnets/) identifies Preprod testnet magic 1. The actual public provider used was `https://preprod.koios.rest/api/v1`. Provider data is a dated observation, not an independently synchronized node or cryptographic attestation of state.

All three requests were HTTP GET and the returned data were used as the test input:

| UTC request time | Endpoint | Response evidence |
|---|---|---|
| 22:09:01.247938 | `/tip` | Conway; epoch 333; absolute slot 142380535; block 5565185; hash `2b0a773df8c4f97ad43c55ca8a0c866ae894952c91f38a65619f5af97db12721` |
| 22:09:04.758421 | `/genesis` | network magic `1`; network ID `Testnet`; system start 1654041600 |
| 22:09:17.119224 | `/epoch_params?_epoch_no=333&select=epoch_no,min_fee_a,min_fee_b,max_tx_size,max_val_size,coins_per_utxo_size,protocol_major,protocol_minor,block_hash` | Epoch 333; protocol 11.0; parameter block hash `e3b3a24cbaa4487c342ea0276f09ec195676c8c783414c3d7b028257fb877834` |

| Parameter actually observed | Value |
|---|---:|
| `coins_per_utxo_size` (lovelace per byte) | 4310 |
| `min_fee_a` (lovelace per byte) | 44 |
| `min_fee_b` (lovelace) | 155381 |
| `max_val_size` (bytes) | 5000 |
| `max_tx_size` (bytes) | 16384 |

The independent [Cardano Serialization Lib](https://github.com/Emurgo/cardano-serialization-lib) npm package `@emurgo/cardano-serialization-lib-nodejs@17.0.0` computed minimum ADA (at a stable fixed point) using these observed parameters. Two fictitious key-hash addresses and native-asset bundles with binary names, including an empty name and a 32-byte name, were selected. The source outpoint was deliberately fabricated; only the Java `CardanoAssetPayment` constructor's reviewed output checks were invoked using the actual RC27 Cardano JAR and its 19 exact locked runtime dependency JARs. Its signing method was not invoked; **no transaction body was generated**.

| Output | Independent CSL output length | Exact minimum lovelace | Actual Java validation at that exact minimum | One lovelace below |
|---|---:|---:|---|---|
| Recipient | 113 bytes | 1,176,630 | Accepted | Rejected |
| Change | 138 bytes | 1,284,380 | Accepted, all expected native assets preserved | Rejected |

The isolated Java process exited successfully (0) and printed the following result:

```
PASS CSL exact recipient floor 1176630, exact change floor 1284380; each one-lovelace-below rejected; change assets preserved.
Local reviewed output validation only. No signature or transaction body was generated.
```

The observed fee and size parameters were supplied to the reviewed intent validator; an actual transaction fee, serialized transaction size, coin selection, real UTXO ownership, signatures, on-chain acceptance and confirmation were **not** established by this test. Test-network address ID zero alone does not distinguish Preview and Preprod; the observed public endpoint and genesis magic provided that network context.

Original public responses are archived verbatim in [cardano-koios-response-log.json](cardano-koios-response-log.json); selected input parameters are [cardano-protocol-parameters.json](cardano-protocol-parameters.json). The independent synthetic inputs and output minima are [cardano-csl-output-floors.json](cardano-csl-output-floors.json).

## Retained raw evidence integrity

| Evidence file | SHA-256 |
|---|---|
| [filecoin-calibration-response-log.json](filecoin-calibration-response-log.json) | `8d21663383a1faabfdb39266901f6c1284cf9e7328996c31df0feff2949bfd2e` |
| [filecoin-calibration-result.txt](filecoin-calibration-result.txt) | `72cd6e0ead4f43c1df3abece6ef2fb97a0eb458d3dc2927c73d05b3ba1542ff0` |
| [cardano-koios-response-log.json](cardano-koios-response-log.json) | `3997d7403ac78ed094d60762600e6bf9e3094c711ff383fd2181617ade96ce2f` |
| [cardano-protocol-parameters.json](cardano-protocol-parameters.json) | `2bf53961534a71eabf8f91a4c39c875031f608fabbc50fb34442bea0a502bb33` |
| [cardano-csl-output-floors.json](cardano-csl-output-floors.json) | `12359863bbbd74b5a4e81bf909790a90afc0e5a03e765be53ab86a7b74ae15c0` |

The JSON files and Filecoin stdout were copied without changing bytes; checksums allow an independent reader to verify the saved observations. These checksums are not digital signatures or proofs of chain finality. The public endpoints can be consulted again for *new* dated evidence, but current responses may differ.

**Acceptance boundary:** no material discrepancy was found in these two scoped checks. RC27 master and its tested Maven ZIP remain frozen. These are live public-network metadata/codec observations plus offline validation, not successful live payments. Live signed transaction execution, receipts/confirmations/reorganizations, custody/key management, independent security audit and a future stable release remain separate gates. No claim of full-chain or universal post-quantum settlement follows from these results.
