// Independent locked Stellar SDK wire oracle. The repetitive seeds are public test
// inputs; this script never connects to a network or submits an envelope.
import { Account, Keypair, Networks, Operation, Transaction, TransactionBuilder } from '@stellar/stellar-sdk';

const payer = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 41));
const recipient = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 42)).publicKey();
const cases = [
    { label: 'at-reviewed-minimum', network: 'TESTNET', reserve: '5000000', units: '10000000',
        sequence: '2000000000000000001', fee: '109', expires: '1900000000' },
    { label: 'mainnet-one-stroop-above-minimum', network: 'PUBLIC', reserve: '6000000', units: '12000001',
        sequence: '91', fee: '250', expires: '1900000101' },
    { label: 'unsigned-32-bit-fee-and-reserve', network: 'TESTNET', reserve: '4294967295', units: '8589934591',
        sequence: '9223372036854775807', fee: '4294967295', expires: '1900000201' },
];

const vectors = cases.map(c => {
    const network = Networks[c.network];
    const units = BigInt(c.units);
    const startingBalance = `${units / 10000000n}.${(units % 10000000n).toString().padStart(7, '0')}`;
    const tx = new TransactionBuilder(new Account(payer.publicKey(), (BigInt(c.sequence) - 1n).toString()), {
        fee: c.fee, networkPassphrase: network, timebounds: { minTime: '0', maxTime: c.expires },
    }).addOperation(Operation.createAccount({ destination: recipient, startingBalance })).build();
    tx.sign(payer);

    const decoded = new Transaction(tx.toXDR(), network);
    const op = decoded.operations[0];
    const [whole, frac = ''] = op.startingBalance.split('.');
    const precise = BigInt(whole) * 10000000n + BigInt(frac.padEnd(7, '0'));
    if (decoded.source !== payer.publicKey() || decoded.operations.length !== 1 ||
        op.type !== 'createAccount' || op.destination !== recipient || op.source !== undefined ||
        decoded.memo.type !== 'none' || decoded.sequence !== c.sequence || decoded.fee !== c.fee ||
        decoded.timeBounds.minTime !== '0' || decoded.timeBounds.maxTime !== c.expires ||
        precise !== units || decoded.signatures.length !== 1 ||
        !payer.verify(decoded.hash(), decoded.signatures[0].signature.toBytes())) {
        throw new Error(`SDK decoded envelope differs from the declared test intent: ${c.label}`);
    }
    const otherNetwork = c.network === 'PUBLIC' ? Networks.TESTNET : Networks.PUBLIC;
    const rebound = new Transaction(tx.toXDR(), otherNetwork);
    if (payer.verify(rebound.hash(), decoded.signatures[0].signature.toBytes())) {
        throw new Error('Unexpected valid signature under another network passphrase');
    }
    return { ...c, sender: payer.publicKey(), recipient, xdr: tx.toXDR(),
        hash: Buffer.from(tx.hash()).toString('hex') };
});
console.log(JSON.stringify(vectors, null, 2));
