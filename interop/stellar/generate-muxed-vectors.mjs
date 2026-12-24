// @stellar/stellar-sdk is the independent, locked wire oracle. All keys are public test inputs.
// No client, server call, submission, or real account is used.
import { Account, Asset, Keypair, MuxedAccount, Networks, Operation, Transaction, TransactionBuilder } from '@stellar/stellar-sdk';

const payer = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 25));
const base = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 26)).publicKey();
const issuer = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 27)).publicKey();
const sequence = '2000000000000000001';
const fee = '109';
const expires = '1900000000';
const cases = [
    { label: 'native-explicit-zero-id', network: 'TESTNET', id: '0', units: '1', code: null },
    { label: 'native-second-id-same-account', network: 'TESTNET', id: '1', units: '1', code: null },
    { label: 'native-high-bit-id', network: 'PUBLIC', id: '9223372036854775808', units: '12345670000001', code: null },
    { label: 'credit-max-uint64-id', network: 'TESTNET', id: '18446744073709551615', units: '9223372036854775807', code: 'USDC' },
    { label: 'credit-alpha12-case-sensitive', network: 'PUBLIC', id: '18446744073709551614', units: '1234567', code: 'Zed012345678' },
];
const vectors = [];
for (const c of cases) {
    const network = Networks[c.network];
    const recipient = new MuxedAccount(new Account(base, '0'), c.id).accountId();
    const asset = c.code === null ? Asset.native() : new Asset(c.code, issuer);
    const units = BigInt(c.units);
    const amount = `${units / 10000000n}.${(units % 10000000n).toString().padStart(7, '0')}`;
    const tx = new TransactionBuilder(new Account(payer.publicKey(), (BigInt(sequence) - 1n).toString()), {
        fee, networkPassphrase: network, timebounds: { minTime: '0', maxTime: expires },
    }).addOperation(Operation.payment({ destination: recipient, asset, amount })).build();
    tx.sign(payer);
    const decoded = new Transaction(tx.toXDR(), network);
    const op = decoded.operations[0];
    const routed = MuxedAccount.fromAddress(op.destination, '0');
    const [whole, fraction = ''] = op.amount.split('.');
    const decodedUnits = BigInt(whole) * 10000000n + BigInt(fraction.padEnd(7, '0'));
    if (decoded.operations.length !== 1 || decoded.source !== payer.publicKey() || op.type !== 'payment' ||
        op.destination !== recipient || routed.baseAccount().accountId() !== base || routed.id() !== c.id ||
        decoded.memo.type !== 'none' || decoded.sequence !== sequence || decoded.fee !== fee ||
        decoded.timeBounds.maxTime !== expires || op.asset.isNative() !== (c.code === null) ||
        (c.code !== null && (op.asset.getCode() !== c.code || op.asset.getIssuer() !== issuer)) || units !== decodedUnits) {
        throw new Error(`SDK decoded payment differs from explicit fixture intent: ${c.label}`);
    }
    vectors.push({ ...c, sender: payer.publicKey(), recipient, base, issuer: c.code === null ? null : issuer,
        sequence, fee, expires, xdr: tx.toXDR(), hash: Buffer.from(tx.hash()).toString('hex') });
}
console.log(JSON.stringify(vectors, null, 2));
