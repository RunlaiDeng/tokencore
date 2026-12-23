import { Wallet, classicAddressToXAddress, decode, xAddressToClassicAddress } from 'xrpl';

const wallet = new Wallet(
  'ED8A88E3DD7409F195FD52DB2D3CBA5D72CA6709BF1D94121BF3748801B40F6F5C',
  'ED' + '01'.repeat(32),
);
// An existing, public, unfunded fixture identity used by XrpPaymentTest.
const classic = 'rhCbJaTnphB8wuYDT6ksStRPZ1oNEAw8A9';
const vectors = [];
for (const test of [false, true]) {
  for (const tag of [false, 0, 42, 4294967295]) {
    const xAddress = classicAddressToXAddress(classic, tag, test);
    const decoded = xAddressToClassicAddress(xAddress);
    if (decoded.classicAddress !== classic || decoded.tag !== tag || decoded.test !== test) {
      throw new Error('Published SDK X-address round trip did not preserve fields');
    }
    // The SDK resolves an X-address inside Wallet.sign without calling any RPC.
    const signed = wallet.sign({
      TransactionType: 'Payment',
      Account: wallet.classicAddress,
      Destination: xAddress,
      Amount: '1234567',
      Fee: '12',
      Flags: 0x80000000,
      Sequence: 7,
      LastLedgerSequence: 123456789,
    });
    const wire = decode(signed.tx_blob);
    if (wire.Destination !== classic || wire.DestinationTag !== (tag === false ? undefined : tag)) {
      throw new Error('Published SDK signed destination did not preserve the expected tag');
    }
    vectors.push({
      classic,
      xAddress,
      tag: tag === false ? null : tag,
      network: test ? 'TEST_NETWORK' : 'MAINNET',
      transaction: signed.tx_blob,
      transactionId: signed.hash,
    });
  }
}
console.log(JSON.stringify({ sdk: 'xrpl@6.0.0', vectors }, null, 2));
