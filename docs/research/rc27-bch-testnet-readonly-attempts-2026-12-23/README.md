# RC27 Bitcoin Cash Testnet4 and Chipnet read-only attempts — 2026-12-23

**Status: public network reachability / live verification not established.** This research note records two independent public test-network access attempts and the boundaries of earlier successful *offline* BCH VM evidence. It does not claim a live block, testnet address RPC, balance, fee, transaction acceptance or settlement. The frozen master source and the RC27 publication are unchanged.

## Frozen source and previously verified package

- Master source commit [`3188d29b8d3eeaa7f93685699a22ba66eedff1e3`](https://github.com/RunlaiDeng/tokencore/commit/3188d29b8d3eeaa7f93685699a22ba66eedff1e3), Maven candidate `3.0.0-rc.27`.
- [Master Actions run 51444247718](https://github.com/RunlaiDeng/tokencore/actions/runs/51444247718) and [candidate artifact 17709307177](https://github.com/RunlaiDeng/tokencore/actions/runs/51444247718/artifacts/17709307177) identify the previously verified published candidate. The outer downloaded archive SHA-256 was `e63d11a9749fdde71ed8438a3e5fe4b0860aad3053188732377912377fdcfb45`; the Maven-layout ZIP SHA-256 was `522a8ed5258f8121225895bf4e9541e20a4710033158d5b9c43348185fb7b4d2`; the actual core candidate JAR SHA-256 was `a0dcb23f6d8327512cf37037fe34b733d32c83fc74e8b67599d8b21f39b8b783`. These hashes refer to the prior verified artifact, not a newly built or altered artifact here.
- The official [Java 21 CI job 158969229357](https://github.com/RunlaiDeng/tokencore/actions/runs/51444247718/job/158969229357) was re-read and confirmed successful, with **Verify packaged Bitcoin Cash payments with the independent BCH VM** (step 12) completed successfully at 21:40:40 UTC. This is existing evidence; no test rerun, new transaction or signing operation took place during this research round.

The frozen [Bitcoin Cash native-payment documentation](https://github.com/RunlaiDeng/tokencore/blob/3188d29b8d3eeaa7f93685699a22ba66eedff1e3/docs/bitcoin-cash-native.md) explains the existing independent `libauth@3.0.0` May 2023 BCH VM tests: four synthetic, token-free native BCH payments; destination types P2PKH20/P2SH20/P2SH32; explicit prefixes; and rejection of mismatched prevout values or omitted token metadata. These are real local VM validations of the actual packed JAR, not remote or later-upgrade validation.

## Documented non-production network/address parameters

Sources of truth for these **static** parameters are the [BCHN supported test-network documentation](https://docs.bitcoincashnode.org/doc/test-networks/), [BCHN chainparams.cpp](https://github.com/bitcoin-cash-node/bitcoin-cash-node/blob/master/src/chainparams.cpp), [BCH CashAddr specification](https://github.com/bitcoincashorg/bitcoincash.org/blob/master/spec/cashaddr.md), and [BCHN 25.0.0 release notes](https://docs.bitcoincashnode.org/doc/release-notes/release-notes-25.0.0/). BCHN source and Electron Cash [network constants](https://github.com/Electron-Cash/Electron-Cash/blob/master/electroncash/networks.py) document the shared Testnet4/Chipnet genesis hash and the shared `bchtest` CashAddress prefix. They describe, but do not prove the current state of, the intended networks.

| Static comparison | Value |
|---|---|
| BCH Testnet4/Chipnet CashAddr prefix | `bchtest` |
| Shared genesis hash | `000000001dd410c49a788668ce26751718cc797474d3152a5fc073dd44fd9f7b` |
| BCHN Testnet4 post-fork reference checkpoint | height 305848, `00000000601bf68f9927154cf55557b1c08245b4d415658d1cbcd1eb4502dabc` |
| BCHN Chipnet post-fork reference checkpoint | height 325627, `000000002bb8a32bd6b1022e5370b10e7dc139770d626e1a0911e6b596cf3069` |

These checkpoints were selected BEFORE requesting public state; they are **reference constants, not observations of the current live tip**. The frozen SDK's documented `BitcoinCashAddress.Network.TESTNET` address-prefix rule matches `bchtest`, but the shared address prefix and genesis cannot identify a particular testnet, enforce fork-specific consensus or prove replay protection. The frozen native-only payment path explicitly requires caller-verified network, UTXOs and relay policy; CashTokens/SLP spending remains unsupported, and legacy BTC-style BCH signing is rejected. No new local address or VM vector was constructed to repeat prior evidence.

## Actual endpoint attempts, UTC

### 1. Public Electrum Testnet4 SSL server

The [Electron Cash Testnet4 server list](https://github.com/Electron-Cash/Electron-Cash/blob/master/electroncash/servers_testnet4.json) specifies `tbch4.loping.net:62002` over TLS. The [Electrum Cash Protocol](https://electrum-cash-protocol.readthedocs.io/en/latest/protocol-methods.html) documents the intended harmless read methods `server.features`, `blockchain.block.header` and `blockchain.headers.subscribe`. The proposed check would compare genesis, a post-fork reference checkpoint and a tip header to expected BCHN network parameters, with verified TLS hostname and CA.

At **2026-12-23 22:55:55.469059 UTC**, the attempted transport failed during DNS resolution: `gaierror [Errno -3] Temporary failure in name resolution`. No TLS handshake or JSON-RPC response was obtained. This is an environment/endpoint reachability failure, not a chain failure or protocol mismatch. [Exact attempt record](electrum-testnet4-headers-evidence.json).

### 2. Separate public HTTPS Chipnet explorer

The [Paytaca Bitcoin Cash Explorer project](https://github.com/paytaca/bitcoincash-explorer) documents `https://chipnet.bchexplorer.info` and the public block count / block hash read endpoints. The independent HTTPS option was tried once, not a retry of the failed TCP endpoint, with three harmless GETs in parallel. No private identity or wallet information was supplied.

| UTC request | Public GET | Actual result |
|---|---|---|
| 22:56:33.375529 | `https://chipnet.bchexplorer.info/api/bch/blockcount` | HTTP 403, Cloudflare error 1010 (access denied) |
| 22:56:33.378725 | `https://chipnet.bchexplorer.info/api/bch/blockhash/0` | HTTP 403, Cloudflare error 1010 |
| 22:56:33.379845 | `https://chipnet.bchexplorer.info/api/bch/blockhash/325627` | HTTP 403, Cloudflare error 1010 |

The service returned an explicit browser-signature access restriction and a non-retryable response. No access restriction was bypassed, no alternate user-agent or proxy was tried, and no further live attempts were made. The actual 403 responses are preserved in [paytaca-chipnet-evidence.json](paytaca-chipnet-evidence.json). They are provider access failures, not evidence of chain availability or unavailability.

## Integrity and result

| Exact archived attempt file | SHA-256 |
|---|---|
| [electrum-testnet4-headers-evidence.json](electrum-testnet4-headers-evidence.json) | `121676954799fc91f03964924ab184ce59393f567471e9928a841397c75eec1d` |
| [paytaca-chipnet-evidence.json](paytaca-chipnet-evidence.json) | `bffd1574b08c1629b1cd77322d22dfcc51a5e7824df7ec55fdef597d5075be38` |

**Conclusion:** the static network/prefix scope and previous JAR/VM evidence remain verified. The fresh public Testnet4/Chipnet runtime check was **blocked / not verified**; no live block data, current parameters, node address behavior or network acceptance were obtained. Do not convert shared static network constants or earlier local VM evidence into a successful new public testnet check. No new signing, account/asset, transaction body, payment, broadcast, release or master change occurred.
