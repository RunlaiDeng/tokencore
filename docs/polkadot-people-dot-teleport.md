# XCM V5 native DOT: Asset Hub → People

This opt-in SDK entry point signs one exact call only:
`PolkadotXcm.limited_teleport_assets` (SCALE call index `0x1f09` on Asset Hub).
The route is the Polkadot **Asset Hub (1000) → People (1004)** sibling pair,
with native DOT as the single asset and execution-fee asset. The remote
beneficiary is a Polkadot SS58 prefix 0 AccountId32, not an arbitrary location.
The same AccountId32 on both chains is valid. The XCM locations/assets are V5;
the source extrinsic remains signed V4, Ed25519 and 64-block mortal, with
native DOT fees and the enabled Asset Hub RFC78 metadata hash.

## Independently checked 2026-12-22 UTC

| | Asset Hub | People |
|---|---|---|
| Spec / version / tx version | `statemint` / 2007002 / 15 | `people-polkadot` / 2007002 / 0 |
| Finalized block | 24744897 | 13903605 |
| Finalized hash | `0x87e9f7eceb79c6c6d943b8de9dd26592c0f87acbad015d8b762bb16213f46261` | `0x8d6436ba1a9d77a180eb20af8ee98ff1d29ef298693ad0a9e38825134a3b170f` |
| SHA-256 of decoded V15 metadata | `4c2d2af3eae617cca4a4d0697f50c7eb48bca15bc169119c47fba45816dcc609` | `9e007594cb1ee74f565f81fc9abaa96482abb88e8a6dfb86cccd343ce0a4a6c9` |
| Read-only RPC pairs | Parity `polkadot-asset-hub-rpc.polkadot.io` and Dwellir `asset-hub-polkadot-rpc.n.dwellir.com` | Parity `polkadot-people-rpc.polkadot.io` and OnFinality `people-polkadot.api.onfinality.io/public-ws` |

Each pair agreed on genesis/version/metadata bytes. The two chains reported
matching Asset Hub egress and People ingress HRMP queue heads and
`TrustedQueryApi_is_trusted_teleporter` returned true for native DOT on both
ends; `is_trusted_reserve` returned false for this pair. Both agreed on
peer XCM version 5 and unsuspended queues. These are historical observations,
not a guarantee that the route is available now.

Both People RPC providers reported the same result for a read-only runtime
simulation of the five-instruction remote message (receive, clear origin, buy
execution, deposit, set topic) against a synthetic beneficiary. The weight
query reported 285,581,000 ref-time and 7,186 proof bytes. A reviewed-weight
example completed and simulated beneficiary credit; a deliberately too-low
weight failed at the barrier without a credit event. The bounds enforced in
the builder include that verified weight floor and People block limits. This
did **not** execute the source extrinsic, queue a real message, spend funds or
confirm live cross-chain credit.

Primary references: [Asset Hub configuration](https://github.com/polkadot-fellows/runtimes/blob/85d06de2e6611a0c3e608a6be5b6fb73d616e64d/system-parachains/asset-hubs/asset-hub-polkadot/src/xcm_config.rs),
[People configuration](https://github.com/polkadot-fellows/runtimes/blob/85d06de2e6611a0c3e608a6be5b6fb73d616e64d/system-parachains/people/people-polkadot/src/xcm_config.rs),
[Polkadot para IDs](https://developers.polkadot.com/node-infrastructure/run-a-node/parachain-rpc/),
and the [pallet semantics](https://github.com/paritytech/polkadot-sdk/blob/b71d4edae336060ead10664d4e6bc8d78ddc1924/polkadot/xcm/pallet-xcm/src/lib.rs).

## Using the offline signer boundary

1. Obtain fresh finalized source/destination data from independent trusted
   sources. Verify the [Asset Hub RFC78 profile](polkadot-asset-hub-runtime.md).
   Verify People genesis, spec and transaction versions and the decoded V15
   SHA-256 (prepend `0x` for the API). Confirm both sides still recognize
   the DOT teleporter and the channel/queues are operational and not paused.
   Then use `PolkadotPeopleDotTeleport.RoutePin.verifyObserved`.
2. Review the exact amount in planck, recipient, and source checkpoint,
   account nonce, native extrinsic fee/tip and XCM delivery fees. Dry-run
   the source call and resultant remote message with the applicable runtime
   APIs, and review the source's remaining balance, both execution outcomes,
   the remote XCM weight, and the net destination amount and minimum balance.
   The two weight fields must meet the pinned floor and fit the People block
   limits; passing the constructor alone does not establish an adequate weight.
3. Construct the signer only after review. `encodeCall` and
   `encodeSigningPayload` allow inspection; `sign` returns the signed
   **source** extrinsic and hash. A People metadata pin is an off-chain
   check; it is not part of the source runtime's signed extensions.

Destination fees are deducted from the gross transfer. No signed minimum-net
amount, fee estimation, broadcasting, destination receipt, trapped asset claim,
reserve transfer, reverse route or support for other parachains/assets is
provided. A too-low weight, channel change or runtime upgrade can strand
assets. Never infer destination credit from source inclusion, a local fixture,
or a successful dry run.

The two offline fixtures use `@polkadot/types` 17.0.2 to expand the actual
Asset Hub V15 metadata, `@polkadot/keyring` 14.0.3 for Ed25519, and
`@polkadot-api/merkleize-metadata` 1.3.4 for RFC78. They reproduce the existing
`Balances.transfer_keep_alive` test fixture before independently serializing
and signing the XCM calls. Test seeds and checkpoints are synthetic. No
Node dependencies were added to the SDK.
