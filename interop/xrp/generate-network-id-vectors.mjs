import { Wallet, decode } from 'xrpl';

// Public, unfunded fixture seed used by XrpPaymentTest. No RPC or submission.
const wallet = new Wallet(
  'ED8A88E3DD7409F195FD52DB2D3CBA5D72CA6709BF1D94121BF3748801B40F6F5C',
  'ED' + '01'.repeat(32),
);
const destination = 'rhCbJaTnphB8wuYDT6ksStRPZ1oNEAw8A9';
const vectors = [];
for (const [networkId, tag] of [[1025, null], [1026, null], [65535, 0], [4294967295, 4294967295]]) {
  const transaction = {
    TransactionType: 'Payment',
    Account: wallet.classicAddress,
    Destination: destination,
    Amount: '1234567',
    Fee: '12',
    Flags: 0x80000000,
    Sequence: 7,
    LastLedgerSequence: 123456789,
    NetworkID: networkId,
    ...(tag === null ? {} : { DestinationTag: tag }),
  };
  const signed = wallet.sign(transaction);
  const wire = decode(signed.tx_blob);
  if (wire.NetworkID !== networkId || wire.DestinationTag !== (tag === null ? undefined : tag)
      || wire.Destination !== destination || !wallet.verifyTransaction(signed.tx_blob)
      || wallet.verifyTransaction({ ...wire, NetworkID: networkId === 1025 ? 1026 : 1025 })) {
    throw new Error('XRPL SDK did not preserve signed network binding or reviewed destination');
  }
  vectors.push({ networkId, tag, transaction: signed.tx_blob, transactionId: signed.hash });
}
console.log(JSON.stringify({ sdk: 'xrpl@6.0.0', vectors }, null, 2));
