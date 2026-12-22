# Polkadot Asset Hub runtime pin

This is one explicit Balances.transfer_keep_alive path for native DOT on
**Polkadot Asset Hub**, not a generic Substrate signer. It builds a signed V4
extrinsic with a 64-block mortal era, Ed25519, native fee asset and
CheckMetadataHash enabled. Supply a current finalized checkpoint and nonce
and independently confirm sufficient free balance, the fee and the
recipient. The library does not query those values or broadcast anything.

## Verified profile as of 2026-12-22 UTC

- Runtime statemint, spec version 2007002, transaction version 15.
  [Polkadot Fellowship runtime releases](https://github.com/polkadot-fellows/runtimes/releases)
  list this Asset Hub build separately from the relay runtime.
- Genesis: 0x68d56f15f85d3136970ec16946040bc1752654e906147f7e43e9d539d7c3de2f.
- Finalized metadata snapshot: block 24741770
  (0xe7624a26e96c3cbceccf9979935e35e4e79e8711f1571b45d4d5f712ec33e18e).
  The polkadot-asset-hub-rpc.polkadot.io and
  asset-hub-polkadot-rpc.n.dwellir.com public endpoints returned the same
  V14 and V15 metadata at that block. The decoded V15 opaque blob SHA-256 was
  4c2d2af3eae617cca4a4d0697f50c7eb48bca15bc169119c47fba45816dcc609.
- [RFC 78](https://polkadot-fellows.github.io/RFCs/approved/0078-merkleized-metadata.html)
  root with DOT (10 decimals, SS58 prefix 0):
  0xd7c692b68b7c6955535d058340e0701886812120325d253ffcc0dcb78320345d.
  This root is not the raw metadata SHA-256.
- Balances.transfer_keep_alive call index is 0x0a03. The encoded extras
  are CheckMortality, compact CheckNonce, ChargeAssetTxPayment (tip and
  None for the native fee asset), and enabled CheckMetadataHash.
  Verified remaining extras are unit types. Signed additional data bind the
  spec/transaction versions, genesis, checkpoint, and digest.

To recheck the pin, read chain_getFinalizedHead, chain_getBlockHash(0),
state_getRuntimeVersion and the V15 opaque metadata with
state_call("Metadata_metadata_at_version","0x0f000000",finalizedHash).
Use @polkadot-api/merkleize-metadata with decimals: 10 and
tokenSymbol: "DOT" (the runtime and prefix are available in metadata),
then pass the independently confirmed profile to RuntimePin.verifyObserved.
Any different runtime, genesis or metadata hash is rejected rather than
assuming that call indices and extensions stay compatible after an upgrade.

The pinned fixture in this repository was generated using
@polkadot/types 17.0.2, @polkadot/keyring 14.0.3, and
@polkadot-api/merkleize-metadata 1.3.4. It uses deliberately synthetic
accounts and checkpoint. It demonstrates serialization and signature
interoperability; it is not a funded on-chain transfer or production
wallet audit.

This profile also anchors the separate [bounded People DOT teleport signer](polkadot-people-dot-teleport.md). It does not change the ABI or semantics of the local keep-alive transfer.
