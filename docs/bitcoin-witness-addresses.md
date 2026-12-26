# Bitcoin witness address interoperability

The Java 8 core exposes `BitcoinWitnessAddress` for offline inspection and
canonical formatting of **public addresses**. It uses Bech32 for version 0
(P2WPKH and P2WSH) and Bech32m for versions 1–16, including 32-byte version 1
Taproot outputs. It checks the version and program size, the selected prefix,
the variant-specific checksum and canonical bit padding. It never repairs an
address. Input can be all uppercase or all lowercase; output is lowercase.

```java
import org.consenlabs.tokencore.wallet.address.BitcoinWitnessAddress;

BitcoinWitnessAddress parsed = BitcoinWitnessAddress.decode(
    BitcoinWitnessAddress.Prefix.MAINNET,
    "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0");
int version = parsed.getVersion();
byte[] program = parsed.getProgram();
String sameAddress = BitcoinWitnessAddress.fromProgram(
    parsed.getPrefix(), version, program).encode();
```

Use the prefix for the intended chain: `MAINNET` (`bc`),
`TESTNET_OR_SIGNET` (`tb`, shared by Bitcoin test networks and signet), or
`REGTEST` (`bcrt`). The shared prefix cannot distinguish testnet from signet.
Successful decoding describes only format, not who controls an address or
whether its witness version is enabled, standard, or spendable. In particular,
do not treat support for reading future-version addresses as permission to use
them for payments.

The existing P2WPKH creator and wallet/payment APIs keep their previous scope.
This codec does not add P2WSH spending, new Taproot signing, an online lookup,
a transaction format, or any network activation.

The tests cover the full positive and negative **witness address** vector sets
from [BIP350](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki)
and four public outputs from [Bitcoin Core v30.2](https://github.com/bitcoin/bitcoin/blob/v30.2/src/test/data/key_io_valid.json)
(regtest P2WSH/P2TR, testnet4 and signet). They compare exact witness programs
and re-encoded addresses to published bytes, not just a round trip. The
independent Maven-layout consumer also tests one published BIP350 vector.
