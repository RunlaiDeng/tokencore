// Official pinned Stellar Foundation SDK; every key/state value is synthetic and PUBLIC.
// Never substitute a real account or fund these test addresses. No network or broadcast.
import { Account, Asset, Keypair, Memo, Networks, Operation, TransactionBuilder, Transaction } from '@stellar/stellar-sdk';

const payer = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 25));
const recipient = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 26)).publicKey();
const issuer = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 27)).publicKey();
const altIssuer = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 28)).publicKey();
const seq = '2000000000000000001';
const fee = '109';
const expires = '1900000000';
const maxMemo = '18446744073709551613';
const cases = [
    { label: 'credit-alpha4', kind: 'payment', network: 'TESTNET', code: 'USDC', issuer, units: '12345670000001', memo: maxMemo },
    { label: 'credit-alpha12', kind: 'payment', network: 'PUBLIC', code: 'Zed012345678', issuer, units: '1', memo: null },
    { label: 'credit-explicit-xlm', kind: 'payment', network: 'TESTNET', code: 'xlm', issuer: altIssuer, units: '9223372036854775807', memo: null },
    { label: 'credit-same-code-other-issuer', kind: 'payment', network: 'TESTNET', code: 'USDC', issuer: altIssuer, units: '12345670000001', memo: maxMemo },
    { label: 'trust-alpha4', kind: 'trustline', network: 'TESTNET', code: 'USDC', issuer, units: '9223372036854775807', memo: null },
    { label: 'trust-alpha12', kind: 'trustline', network: 'PUBLIC', code: 'Zed012345678', issuer, units: '1', memo: maxMemo },
];
const vectors = [];
for (const c of cases) {
    const network = Networks[c.network];
    const asset = new Asset(c.code, c.issuer);
    const raw = BigInt(c.units);
    const amount = (raw / 10000000n).toString() + '.' + (raw % 10000000n).toString().padStart(7, '0');
    const builder = new TransactionBuilder(new Account(payer.publicKey(), (BigInt(seq) - 1n).toString()), {
        fee, networkPassphrase: network, timebounds: { minTime: '0', maxTime: expires },
    });
    if (c.memo !== null) builder.addMemo(Memo.id(c.memo));
    builder.addOperation(c.kind === 'payment'
        ? Operation.payment({ destination: recipient, asset, amount })
        : Operation.changeTrust({ asset, limit: amount }));
    const tx = builder.build();
    tx.sign(payer);
    const decoded = new Transaction(tx.toXDR(), network);
    const op = decoded.operations[0];
    const decodedAsset = c.kind === 'payment' ? op.asset : op.line;
    const decodedAmount = c.kind === 'payment' ? op.amount : op.limit;
    const [whole, fraction = ''] = decodedAmount.split('.');
    const decodedUnits = BigInt(whole) * 10000000n + BigInt(fraction.padEnd(7, '0'));
    if (decodedUnits !== raw || decoded.operations.length !== 1 || decodedAsset.isNative() || decodedAsset.getCode() !== c.code
        || decodedAsset.getIssuer() !== c.issuer || (c.kind === 'payment' ? op.destination !== recipient || op.type !== 'payment' : op.type !== 'changeTrust')) {
        throw new Error('SDK decoded operation differs from explicit fixture intent');
    }
    vectors.push({ ...c, sender: payer.publicKey(), recipient, seq, fee, expires,
        xdr: tx.toXDR(), hash: Buffer.from(tx.hash()).toString('hex') });
}
console.log(JSON.stringify(vectors, null, 2));
