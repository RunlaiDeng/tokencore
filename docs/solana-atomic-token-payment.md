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
ordinary initialized non-native token accounts. The ordinary Token-2022 path
supports a base mint with **no extensions** and canonical ATAs with only
`ImmutableOwner`. A separate explicit fee profile adds **only**
`TransferFeeConfig`, described below. Hooks, memo requirements, mixed or
unknown extensions, wrapped SOL, delegates as signers, program-owned recipients,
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

## Opt-in fee-bearing Token-2022

Use `quoteToken2022TransferFee(mint, gross, decimals, observedEpoch, mintSnapshot)`
with a trusted mint snapshot and confirmed epoch from the intended cluster.
The quote exposes the gross amount debited, exact expected token fee, amount
credited after the fee, chosen fee schedule, rate in basis points, and fee cap.
Fee math is the ceiling of gross × basis points / 10,000, capped by the active
schedule. The quote is not a transaction and does not check available balance.

After reviewing those three amounts, pass the quote to
`withToken2022TransferFee(sender, recipient, reviewedQuote, blockhash, format,
mintSnapshot, sourceSnapshot, recipientSnapshot)`. The builder rechecks the
quote against the mint and only accepts the single fee mint extension with
canonical ATAs carrying `ImmutableOwner` plus `TransferFeeAmount`.
The second instruction is `TransferCheckedWithFee`, not plain
`TransferChecked`: the Token-2022 program requires the signed expected fee
to equal its current calculation. A later epoch with a different fee fails
and reverts the ATA creation; a later epoch with the same calculated fee can
still succeed. The epoch itself is not a signed program limit. The token fee
is distinct from transaction fees and ATA rent in SOL.

## Evidence

The offline vectors come from the Rust Solana SDK through
[solders 0.29.0](https://pypi.org/project/solders/0.29.0/). For both token
programs in both message formats, the test-only runner compares the packed
Java JAR's message, signature, and signed transaction with the Rust SDK and
executes the exact bytes in [LiteSVM](https://litesvm.github.io/litesvm/). The
official bundled programs initialize the synthetic mint and source ATA. The
tests check recipient ATA creation, fee/rent, reuse, and a stale-balance
failure in the second instruction that leaves no new ATA but retains the fee.
Fee-bearing cases update a synthetic mint's schedule through the Token-2022
program, compare the ceiling and cap, check precise net credit and withheld
tokens, and prove rollback when an epoch change rejects the quoted fee. The
official TypeScript Token-2022 client 0.21.0 was also used independently to
decode these mint and ATA extension layouts and match the fee instruction
data byte for byte.
No network, real keys, assets or on-chain settlement are involved.

On Linux x86-64 with Python 3.10+ and a supported JDK:

```sh
svm_env="$(mktemp -d)"
python3 -m venv "$svm_env"
"$svm_env/bin/python" -m pip install --require-hashes --only-binary=:all: \
  -r interop/solana/requirements-linux-x86_64.txt
./gradlew writeSolanaSvmClasspath
"$svm_env/bin/python" interop/solana/oracle.py --candidate-classpath build/interop/solana-classpath.txt
PYTHONDONTWRITEBYTECODE=1 "$svm_env/bin/python" interop/solana/fee_oracle.py \
  --candidate-classpath build/interop/solana-classpath.txt
```

Primary Solana references:
[Create a Token Account](https://solana.com/developers/docs/tokens/basics/create-token-account),
[Transfer Tokens](https://solana.com/developers/docs/tokens/basics/transfer-tokens),
[Token-2022 Transfer Fees](https://solana.com/developers/docs/tokens/extensions/transfer-fees),
and the [Transaction Pipeline](https://solana.com/developers/docs/core/transactions/transaction-pipeline).
