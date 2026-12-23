# RC27 XRP Ledger Testnet read-only evidence — 2026-12-23

**Research evidence only, not a release or a network settlement test.** This document supplements the previous [Filecoin and Cardano record](../rc27-testnet-readonly-2026-12-23/README.md) without changing the frozen Tokencore 3.0.0-rc.27 source or Maven publication.

## Actual candidate tested

- Master source commit: [`3188d29b8d3eeaa7f93685699a22ba66eedff1e3`](https://github.com/RunlaiDeng/tokencore/commit/3188d29b8d3eeaa7f93685699a22ba66eedff1e3).
- [Master CI run 51444247718](https://github.com/RunlaiDeng/tokencore/actions/runs/51444247718), [candidate artifact 17709307177](https://github.com/RunlaiDeng/tokencore/actions/runs/51444247718/artifacts/17709307177).
- Outer CI artifact SHA-256: `e63d11a9749fdde71ed8438a3e5fe4b0860aad3053188732377912377fdcfb45`. Verified existing archive and exact SOURCE_COMMIT before extracting the JAR. Maven ZIP SHA-256: `522a8ed5258f8121225895bf4e9541e20a4710033158d5b9c43348185fb7b4d2`.
- Actual extracted `tokencore-3.0.0-rc.27.jar` SHA-256: `a0dcb23f6d8327512cf37037fe34b733d32c83fc74e8b67599d8b21f39b8b783`, matching the candidate manifest. Java probe checked the JAR code-source path; no rebuilt source/classes were used.
- Independent codec was the existing official XRPL SDK dependency [ripple-address-codec 6.0.0](https://github.com/XRPLF/xrpl.js/tree/main/packages/ripple-address-codec), pinned by the frozen publication's `interop/xrp/package-lock.json`.

No keys or actual account/identity were used. Both input IDs were arbitrary public 20-byte patterns derived from public labels, not keypairs. No account creation, faucet, actual money, asset or UTXO query, transaction body, signature, broadcast or settlement. One synthetic address syntax query compared the two encodings of the same unfunded arbitrary AccountID; it returned only errors.

## Observed Testnet network

**UTC:** 2026-12-23 22:45:42.254756. XRP Ledger [public server documentation](https://xrpl.org/docs/tutorials) and [official Testnet example](https://xrpl.org/docs/tutorials/payments/use-payment-channels) list the public Ripple Testnet JSON-RPC endpoint `https://s.altnet.rippletest.net:51234/`. The published [server_info reference](https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/server-info-methods/server_info) describes its fields. Direct HTTP POST `{"method":"server_info","params":[{"api_version":2}],"id":1}` returned HTTP 200, status success, and:

| Observed field | Result |
|---|---|
| `network_id` | 1 |
| `server_state` | full |
| `build_version` | 3.5.0 |
| Validated ledger sequence | 739288 |
| Validated ledger hash | `01503868E3B0C4D38C4F98BCA5AE53A8335FBB4D93B0E33A0C9D4520311890B9` |
| Ledger age | 3 seconds |
| Base fee | 0.00001 XRP (10 drops) |
| Base reserve | 1 XRP |
| Incremental reserve | 0.2 XRP |

These are dated Testnet observations, not future guaranteed fee quotes or evidence of a balance. The official [NetworkID specification](https://xrpl.org/docs/references/protocol/transactions/common-fields#networkid-field) requires omitting the field for network IDs no greater than 1024 and explicitly lists Testnet as network ID 1. The frozen [XRP X-address API scope](https://github.com/RunlaiDeng/tokencore/blob/3188d29b8d3eeaa7f93685699a22ba66eedff1e3/docs/xrp-x-address.md) omits that field and does not cover sidechains requiring it. The observed network is consistent with that stated scope. This is a network-context comparison, not an on-chain transaction-format acceptance test or a proof of replay protection. A `T` X-address prefix alone does not identify this specific Testnet.

The [selected server-info response](server-info-selected-evidence.json) retains the request, endpoint, HTTP status, timestamp, and all fields above. It is explicitly a projection, not the complete node response: unrelated counters, public node identity and ports were omitted. SHA-256 of the original locally retained entire response record: `689cfc431a9877ea7015a98cf97a833a597f0750fdb92f2d22d873eb18e29d14`.

## Independent actual-JAR address conversion

Used the official codec to encode two new arbitrary 20-byte AccountIDs (including one with a leading-zero byte). For each, tested both Mainnet and Test-network X-address prefixes and four tag cases: **absent**, **0**, **2712847316 (0xa1b2c3d4)**, and **4294967295 (unsigned 32-bit maximum)**. There were 16 unique expected X-addresses.

Actual RC27 JAR's `XrpXAddress.encode/decode` matched all 16 expected addresses and returned the exact classic address, tag and network; `XrpAddressCreator.decodeClassic` returned the original raw account bytes. The 16 wrong-expected-network calls to `XrpPayment.toXAddress` all rejected; the frozen API validates the recipient network before its payment constructor. Negative tag and one-above-uint32-max inputs also rejected. Neither signing nor transaction serialization was called.

Representative test-network results for the first synthetic ID:

| Tag | Exact expected and actual X-address |
|---|---|
| Absent | `T7FBozruyJAZXPrGDSw8VRdFKMwuEWETHydeRez91s1tgtA` |
| 0 | `T7FBozruyJAZXPrGDSw8VRdFKMwuEWLHVGaGfEQagy6btLe` |
| 2712847316 | `T7FBozruyJAZXPrGDSw8VRdFKMwuEWQJMtUP6E423X8bg8C` |
| 4294967295 | `T7FBozruyJAZXPrGDSw8VRdFKMwuEWRfgYY1hpHqxGpNHfv` |

Full independent test inputs and expected values are [official-sdk-vectors.json](official-sdk-vectors.json). Actual Java stdout with all 16 rows and result is [local-codec-result.txt](local-codec-result.txt).

## Remote native address syntax, same fixed validated ledger

The official [XRPL address specification](https://xrpl.org/docs/concepts/accounts/addresses) distinguishes the wallet/client X-address container from the protocol's classic address. The [account_info RPC](https://xrpl.org/docs/references/http-websocket-apis/public-api-methods/account-methods/account_info) is read-only. A pair of queries at the same fixed validated ledger hash were sent to the already identified Testnet server, solely for an arbitrary synthetic AccountID and its tagged test-network X-address. No actual account was known, provisioned or accessed, and returned data contained no account balance.

| UTC request time | Sent synthetic address to account_info | Actual remote response |
|---|---|---|
| 22:47:04.657921 | Classic `r35r39ASudreqS4D598rJXmjeQ1EMird97` | `actNotFound` (19), Account not found. |
| 22:47:20.127337 | Tagged T-address `T7FBozruyJAZXPrGDSw8VRdFKMwuEWQJMtUP6E423X8bg8C` | `actMalformed` (35), Account malformed. |

Both actual JSON responses reported validated ledger 739288, the exact hash above, and `validated:true`. The classic decoding output is syntactically recognised by this RPC but does not exist at that ledger. The raw tagged X-address was rejected by this RPC. This independently confirms why client-side unwrapping is necessary; it is not evidence of an actual existing recipient, successful payment or universal behavior across all server methods.

Original requests and responses are retained without byte changes in [account-syntax-evidence.json](account-syntax-evidence.json).

## Evidence checksums

| File | SHA-256 |
|---|---|
| [account-syntax-evidence.json](account-syntax-evidence.json) | `8bd6e74c93d1226e001637f397fba664b5d3d455b09e256c108142f8303b0dce` |
| [official-sdk-vectors.json](official-sdk-vectors.json) | `55698fc91b64e9c5bb3968b34f653f6ffd3609f4acaa691190139fd067a42479` |
| [local-codec-result.txt](local-codec-result.txt) | `485250f7aa2d9a2803d28b201b6467ac0fc5933d7c94e3f99d0cf852b949514a` |
| [server-info-selected-evidence.json](server-info-selected-evidence.json) | `e21c94cbfb9eeae78f2b9ff7d8311c15c8ba99372853dd482292f39ac17c03a9` |

No material discrepancy was found in the scoped test. This is public read-only network identity, ledger context, account syntax, and independent address-codec evidence. It is not live XRP transfer, receipt, validated settlement, account creation, actual fee execution, broad chain compatibility, or protection against replay on legacy networks. Live transaction lifecycle, custody and external security audit remain separate gates. This research branch leaves the RC27 master source, publication and stable Release state unchanged.
