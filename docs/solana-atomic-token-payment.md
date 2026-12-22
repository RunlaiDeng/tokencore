# Solana: create the recipient ATA and pay in one transaction

`SolanaAtomicTokenPayment` builds a single transaction with two instructions,
in this order: Associated Token Program `CreateIdempotent`, then token program
`TransferChecked`. The recipient ATA is derived rather than supplied as a
free-form output. An existing valid ATA is reused; if a later instruction fails,
the newly created ATA and balance changes revert. Solana can still charge the
transaction fee when instructions fail.

Supported: one ordinary wallet owns the canonical source ATA, signs, and pays
the fee and any destination ATA rent. The recipient is another on-curve wallet.
Legacy and static-account v0 messages are both supported. Classic SPL supports
ordinary initialized non-native token accounts. Token-2022 supports a base mint
with **no extensions** and canonical ATAs with only the program's automatic
`ImmutableOwner`. Transfer fees, hooks, memo requirements, additional mint or
account extensions, wrapped SOL, delegates as signers, program-owned recipients,
sponsored payments, address lookup tables and durable nonces are not supported.

## Prepare offline

1. Select the intended cluster, known mint and exact token program. Obtain a
   fresh blockhash and one aligned trusted snapshot of the mint and both
   canonical ATAs. Use `SolanaAssociatedTokenAccount.deriveAddress` if helpful.
2. Provide each account's address, RPC account owner (the token program),
   executable flag and raw account bytes as an `AccountSnapshot`.
   Pass `Optional.empty()` only if the same read confirms the recipient ATA
   is absent. The builder validates address and owner, mint/decimals, authority,
   token-account layout and state, and source token balance. It cannot detect
   dishonest or stale snapshots.
3. Construct `SolanaAtomicTokenPayment` with sender, recipient, intended mint,
   amount in raw units, expected decimals, blockhash, token program, format,
   mint snapshot, sender snapshot and optional recipient snapshot. Use
   `sign(seed)` or `signTransaction(..., wallet)` with the sender's Solana
   key. Simulate against fresh state and independently confirm SOL for
   fees/rent before choosing to broadcast in your application.

The SDK does not access RPC or broadcast, remember a last-valid block height,
estimate fees, or confirm settlement. An exactly correct message does not
guarantee a future successful payment.

## Evidence

The offline vectors come from the Rust Solana SDK through
[solders 0.29.0](https://pypi.org/project/solders/0.29.0/). For both token
programs in both message formats, the test-only runner compares the packed
Java JAR's message, signature, and signed transaction with the Rust SDK and
executes the exact bytes in [LiteSVM](https://litesvm.github.io/litesvm/). The
official bundled programs initialize the synthetic mint and source ATA. The
tests check recipient ATA creation, fee/rent, reuse, and a stale-balance
failure in the second instruction that leaves no new ATA but retains the fee.
No network, real keys, assets or on-chain settlement are involved.

On Linux x86-64 with Python 3.10+ and a supported JDK:

```sh
svm_env="$(mktemp -d)"
python3 -m venv "$svm_env"
"$svm_env/bin/python" -m pip install --require-hashes --only-binary=:all: \
  -r interop/solana/requirements-linux-x86_64.txt
./gradlew writeSolanaSvmClasspath
"$svm_env/bin/python" interop/solana/oracle.py --candidate-classpath build/interop/solana-classpath.txt
```

Primary Solana references:
[Create a Token Account](https://solana.com/developers/docs/tokens/basics/create-token-account),
[Transfer Tokens](https://solana.com/developers/docs/tokens/basics/transfer-tokens),
and the [Transaction Pipeline](https://solana.com/developers/docs/core/transactions/transaction-pipeline).
