# Native Bitcoin Cash offline payment

The BCH fork introduced its own transaction-signature format. BTC legacy
SIGHASH_ALL signatures are not valid substitutes for native BCH signatures.
The original `BitcoinTransaction` methods now reject BCH wallets/explicit
BCH chain selection before decryption, signing or mutation. Existing wallet
address IDs and key files are unchanged.

The new `BitcoinCashPayment` path is for **native BCH only**, using the
[Bitcoin Cash signing serialization](https://reference.cash/protocol/blockchain/transaction/transaction-signing)
and the [CashTokens-era SIGHASH_UTXOS specification](https://github.com/cashtokens/cashtokens).
It uses SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_UTXOS (0x61, zero fork ID).
This commits all UTXOs' exact values and serialized outputs, including
the absence of token metadata, before signing. An actual previous-output
value or omitted token prefix that differs from the reviewed data invalidates
the signature, even when basic coin conservation would otherwise balance.

## Public API

```java
import org.consenlabs.tokencore.wallet.address.BitcoinCashAddress;
import org.consenlabs.tokencore.wallet.address.BitcoinCashAddress.Network;
import org.consenlabs.tokencore.wallet.transaction.BitcoinCashPayment;
import java.util.Collections;

// Variables come from authenticated, reviewed inputs on the intended BCH network.
String sender = BitcoinCashAddress.fromPrivateKey(Network.TESTNET, senderKey).encode();
BitcoinCashPayment.Input input = new BitcoinCashPayment.Input(
        verifiedTxId, verifiedOutputIndex, verifiedSatoshis, verifiedCompleteLockingBytecodeHex);
BitcoinCashPayment payment = new BitcoinCashPayment(Network.TESTNET, Collections.singletonList(input),
        sender, reviewedPrefixedCashAddress, paymentSatoshis, reviewedFeeSatoshis);
long changeSatoshis = payment.getChangeSatoshis();
// Verify intended output, exact fee and change before authorization.
var signed = payment.sign(Network.TESTNET, senderKey);
String rawTxHex = signed.getSignedTx(), txId = signed.getTxHash();
```

- `BitcoinCashAddress` requires an explicit expected prefix (`bitcoincash:`,
  `bchtest:`, `bchreg:`), exact checksum and canonical address encoding from
  the [CashAddress specification](https://github.com/bitcoincashorg/bitcoincash.org/blob/master/spec/cashaddr.md).
  Supports ordinary P2PKH20, P2SH20 and P2SH32 destination scripts, not token-aware,
  reserved types, prefixless or ambiguous legacy Base58 recipients. New compressed
  key addresses do not overwrite legacy storage. Existing owners must identify
  and independently verify their original key and on-chain script; no automatic
  HD or uncompressed-key migration.
- Supply the **actual complete** token-free, unspent P2PKH source output
  information, not an address-derived guess. 100-input limit, one compressed
  spending key, exact reviewed satoshi amounts and fee, order preserved.
  Change returns to the same sender. Positive outputs use a conservative
  application floor of 600 sats; small change is rejected, not consumed as
  more fee. The filter rejects visible token prefixes and unrelated scripts.
- Native BCH addresses cannot prove the intended chain or recipient's
  ownership: check intended network (including which testnet), UTXOs,
  receiver behavior, dust and relay policy with your own trusted node.

This is an offline signer with no broadcast, account discovery, fees or
UTXO selection, live balance, BCH chain confirmation or backend integration.
No token management, CashTokens/SLP spending, redeem-script spending, PSBT,
Schnorr, multi-signature, uncompressed/HD key signing, BTC/BSV/eCash replay
protection guarantee or other fork certification. A token-free native
transaction cannot be inferred from ticker or address format alone; confirm
the complete UTXO data.

## Independent VM evidence

Test-only pinned [libauth 3.0.0](https://github.com/bitauth/libauth) creates four
transactions with public fixture keys and fabricated UTXOs. Its BCH May 2023
VM (standard rules) independently verifies the complete transactions,
including script checks. The cases cover one and two inputs, no change and
explicit change, P2PKH/P2SH20/P2SH32 destinations, and three address prefixes.
Java tests compare exact raw transaction bytes/transaction IDs, check all
legacy-signer fail-closed routes, and reject malformed addresses, wrong
network/key, duplicate input, and insufficient/dust/oversized amounts. CI
regenerates the vector and sends the actual packaged Java JAR output back
through that independent VM. For each real candidate transaction, the VM
additionally rejects a modified previous-output value and previously omitted
token metadata with a signature-verification error. These are real local
script/transaction validations, not a full node or network settlement.

```sh
npm ci --prefix interop/bch --ignore-scripts
node interop/bch/generate-vectors.mjs /tmp/bch-vectors.json
cmp src/test/resources/bch/vector.json /tmp/bch-vectors.json
./gradlew test writeBchInteropClasspath
java --class-path "$(cat build/interop/bch-classpath.txt)" interop/bch/VerifyPackaged.java /tmp/bch-vectors.json > /tmp/bch-candidate.json
node interop/bch/verify-candidate.mjs /tmp/bch-vectors.json /tmp/bch-candidate.json
```
