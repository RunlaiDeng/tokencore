# Read-only live network evidence

These opt-in probes are separate from offline tests and normal CI. They use
public, read-only endpoints with no accounts, private keys, signed payloads,
broadcasts, tokens, or production settings. They do not add an RPC API or
runtime dependency to the library.

| Probe | What a positive result means | What it does not mean |
| --- | --- | --- |
| Sui Testnet and Mainnet | The official GraphQL endpoint reports the expected chain and epoch, with `mldsa65_auth=true` | Tokencore signed or settled a payment; Move verification, HSMs, recovery, aliases or every account are covered |
| NEAR Testnet and Mainnet | The official RPC reports the expected chain in its final configuration and a protocol version at or above NEP-645's activation version 85 | The named account has an authorized key, or a Tokencore transaction was accepted or settled |
| Aptos Testnet and Mainnet | The official REST view returns true for AIP-137 feature 107 on the expected chain, with ledger version and epoch | A funded SingleKey account exists, a signature was accepted, or native APT settled |
| Solana Devnet | Devnet genesis matched, and the node quoted the same positive fee for the packaged Java SDK's unsigned legacy and static-key v0 one-lamport messages | The payer is funded, a signed transaction executed, the recipient got SOL, or SPL/Token-2022 transfer and confirmation passed on Devnet |

## Run

Use a full JDK 21 or 25 and Python 3. The Solana probe uses the same packed-JAR
classpath as the local Solana interoperability runner:

```sh
./gradlew writeSolanaSvmClasspath
python3 scripts/live_network_readonly.py
```

Use `--check sui`, `--check near`, `--check aptos` or `--check solana` (repeatable) to run a
subset. No Gradle step is needed for the Sui, NEAR or Aptos metadata probes. An unavailable or
unexpected result is reported as `not_verified` and exits nonzero; it neither
proves a protocol lacks the feature nor turns a partial observation into a
pass. The unsigned Solana payload uses the public example addresses from
the official RPC documentation and a fresh finalized blockhash. Its SHA-256
is reported for comparison, not as a transaction ID. Quotes expire with the
blockhash. The offline response-contract tests are independent of public RPC
health:

```sh
python3 -m unittest discover -s scripts -p 'test_live_network_readonly.py'
```

## Verified snapshot

Observed 2026-12-23 18:56 UTC against core source
`4db777c4af9dd0a4ac0a03c39d041ded5d3befee`. This is dated evidence, not a
promise of the next epoch or an instruction to skip current state checks.

- Sui Testnet epoch 1322 and Mainnet epoch 1350: protocol 147,
  `mldsa65_auth=true` in both.
- NEAR Testnet and Mainnet: finalized protocol 89, above NEP-645's threshold
  of 85.
- Solana Devnet: genesis `EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG`;
  finalized blockhash `ConmHZ2opMbhXYxsGuP4aDVc8H4AqTFgDrECU2SHvrin` at slot
  536321889. Legacy and v0 unsigned messages each quoted 5000 lamports, at
  slots 536321936 and 536321957 respectively.

Additional Aptos observations on 2026-12-23 19:32 UTC: the official
`0x1::features::is_enabled` view returned `[true]` for feature ID 107 on
both Mainnet (chain ID 1, ledger version 8627819872, epoch 18468) and
Testnet (chain ID 2, ledger version 996880094, epoch 2802). The test uses
no account, signature or transaction. See [the AIP-137 account guide](aptos-slh-dsa-128s.md)
and [the official view definition](https://aptos.dev/move-reference/mainnet/move-stdlib/features).

For protocol details, see the
[Sui account signature specification and support notes](https://docs.sui.io/develop/transactions/transaction-auth/post-quantum-signatures),
[Sui's public GraphQL endpoint guide](https://docs.sui.io/develop/accessing-data/graphql/graphql-rpc),
[NEP-645](https://github.com/near/NEPs/blob/master/neps/nep-0645.md),
[NEAR's protocol-config RPC](https://docs.near.org/api-reference/post-experimental_protocol_config),
and the [Solana fee RPC](https://solana.com/developers/docs/rpc/http/getfeeformessage).

Signing and settlement remain separate acceptance gates. In particular, a
quoted fee or protocol capability is not a confirmed transfer, and these
checks are not evidence for production compatibility, general post-quantum
security across all chains, external audit, or completion of the 3.0 scope.
