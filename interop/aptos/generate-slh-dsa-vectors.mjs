// Official Aptos SDK public deterministic AIP-137 test vectors only.
// Never substitute a funded key. No network calls or broadcasting.
import {
    AccountAddress, ChainId, EntryFunction, RawTransaction, SimpleTransaction,
    SingleKeyAccount, TransactionPayloadEntryFunction, U64,
    generateSignedTransaction, generateUserTransactionHash, generateSigningMessageForTransaction,
    SignedTransaction, Deserializer,
} from '@aptos-labs/ts-sdk';
import { SlhDsaSha2128sPrivateKey } from '@aptos-labs/ts-sdk/slh-dsa-sha2-128s';
import { createHash } from 'node:crypto';
const sha256 = b => createHash('sha256').update(b).digest('hex');
const hex = b => Buffer.from(b).toString('hex');
const phrase12 = 'neither lonely flavor argue grass remind eye tag avocado spot unusual intact';
const phrase24 = [...Array(23).fill('abandon'), 'art'].join(' ');
const keys = [
    { label: 'three-seed', path: null, key: new SlhDsaSha2128sPrivateKey(Uint8Array.from({length:48}, (_,i)=>i), false) },
    { label: 'mnemonic-12', path: "m/44'/637'/0'/0'/0'", key: SlhDsaSha2128sPrivateKey.fromDerivationPath("m/44'/637'/0'/0'/0'", phrase12) },
    { label: 'mnemonic-24-boundary', path: "m/44'/637'/2147483647'/1'/2'", key: SlhDsaSha2128sPrivateKey.fromDerivationPath("m/44'/637'/2147483647'/1'/2'", phrase24) },
];
const result = [];
for (const item of keys) {
    const account = new SingleKeyAccount({privateKey:item.key});
    const publicKey = item.key.publicKey();
    const seed = item.key.toUint8Array();
    const row = {
        label:item.label,path:item.path,seed:hex(seed),publicKey:hex(publicKey.toUint8Array()),
        address:account.accountAddress.toStringLong(),
    };
    if (item.label !== 'mnemonic-24-boundary') {
        const amount = item.label==='three-seed' ? 123456789n : 18446744073709551615n;
        const sequence = item.label==='three-seed' ? 9n : 18446744073709551615n;
        const maxGas = 20000n, gasPrice=100n, expiry=1700000123n, chainId=42;
        const recipient=AccountAddress.from('0x' + 'feed'.padStart(64,'0'));
        const raw = new RawTransaction(
            account.accountAddress, sequence,
            new TransactionPayloadEntryFunction(
                EntryFunction.build('0x1::aptos_account','transfer',[],[recipient,new U64(amount)])
            ),
            maxGas, gasPrice, expiry, new ChainId(chainId)
        );
        const transaction = new SimpleTransaction(raw);
        const senderAuthenticator = account.signTransactionWithAuthenticator(transaction);
        const args = {transaction, senderAuthenticator};
        const signed = generateSignedTransaction(args);
        const deserializer = new Deserializer(signed);
        const decoded = SignedTransaction.deserialize(deserializer);
        const senderAuth = decoded.authenticator.sender;
        if (!senderAuth.public_key.verifySignature({
            message: generateSigningMessageForTransaction(transaction), signature: senderAuth.signature,
        })) throw new Error('Official SDK signature verification failed');
        const sigBytes = senderAuth.signature.signature.toUint8Array();
        Object.assign(row,{amount:amount.toString(),sequence:sequence.toString(),recipient:recipient.toStringLong(),
            maxGas:maxGas.toString(),gasPrice:gasPrice.toString(),expiry:expiry.toString(),chainId,
            raw:Buffer.from(raw.bcsToBytes()).toString('base64'),
            signedSha256:sha256(signed),signatureSha256:sha256(sigBytes),txHash:generateUserTransactionHash(args)});
    }
    result.push(row);
    item.key.clear();
}
console.log(JSON.stringify(result,null,2));

