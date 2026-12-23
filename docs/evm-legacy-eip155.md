# Legacy EVM chain-ID signing

`EthereumTransaction` signs protected type-0 EIP-155 transactions offline.
For raw-key use call `sign(BigInteger chainId, byte[] privateKey)`; for an
existing encrypted wallet use `signTransaction(String chainID, String password,
Wallet wallet)`. A string must contain only ASCII decimal digits with no
leading zero, sign, spaces or alternate radix. A chain ID must be in
`1..18446744073709551615`; malformed input fails before the wallet unlocks.
The first six fields and the existing signing engine are unchanged. The
signing preimage binds the full chain ID, and the signed RLP retains the
entire unsigned `v`, including values that need 66 bits at the upper edge.

Use the ID verified for the intended network. The SDK does not authenticate a
node, register a network, broadcast, or guarantee on-chain acceptance. An
application using the older SDK may still have a stricter range; do not
remove that guard until it consumes and tests the upgraded artifact.
For either protected legacy or EIP-1559 wallet-backed signing, the encrypted
wallet must be EVM-typed and its recorded address must match the decrypted key.
The generic Ethereum keystore can sign on an explicitly selected EVM chain;
a named EVM wallet must match its registered chain ID. The raw-key entry
points do not take wallet metadata.

The official EIP-155 example and Ethers 6.18.0 test vectors verify raw
transaction bytes, transaction hashes, recovered sender and the different
signing domain when the chain ID changes. Vectors include the old signed-int
overflow boundary, IDs wider than 31/53/63 bits, uint64 maximum, contract
creation and a separate EIP-1559 regression. Everything uses public fixture
keys and executes without an Ethereum connection.

References: [EIP-155](https://eips.ethereum.org/EIPS/eip-155) and the
[Ethereum Osaka execution specification](https://github.com/ethereum/execution-specs/blob/forks/bogota/src/ethereum/forks/osaka/transactions.py),
whose legacy chain-ID validation uses uint64.
