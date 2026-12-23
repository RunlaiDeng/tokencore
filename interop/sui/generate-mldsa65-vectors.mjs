// Official @mysten/sui pinned SDK oracle for PUBLIC test mnemonics only.
// Never substitute a funded wallet phrase. No network, signing or broadcast.
import { MLDSA65Keypair } from '@mysten/sui/keypairs/mldsa65';
import { decodeSuiPrivateKey } from '@mysten/sui/cryptography';
import { pbkdf2Sync, createHash } from 'node:crypto';

const phrase12 = 'neither lonely flavor argue grass remind eye tag avocado spot unusual intact'; // Solana Cookbook
const phrase24 = [...Array(23).fill('abandon'), 'art'].join(' '); // standard public BIP-39 example
const vectors = [];
for (const [label, phrase, path, pass] of [
    ['cookbook', phrase12, "m/94'/784'/0'/0'/0'", ''],
    ['alternative', phrase12, "m/94'/784'/2'/1'/4'", ''],
    ['last-index', phrase12, "m/94'/784'/2147483647'/0'/0'", ''],
    ['256-bit-example', phrase24, "m/94'/784'/0'/0'/0'", ''],
    ['nfkd-passphrase', phrase24, "m/94'/784'/1'/1'/1'", "  caf\u00e9  "],
]) {
    const kp = pass
        ? MLDSA65Keypair.deriveKeypairFromSeed(
            pbkdf2Sync(phrase.normalize('NFKD'), 'mnemonic' + pass.normalize('NFKD'), 2048, 64, 'sha512'), path)
        : MLDSA65Keypair.deriveKeypair(phrase, path);
    const { scheme, secretKey } = decodeSuiPrivateKey(kp.getSecretKey());
    vectors.push({ label, path, scheme, seed: Buffer.from(secretKey).toString('hex'),
        address: kp.getPublicKey().toSuiAddress(),
        publicKeySha256: createHash('sha256').update(kp.getPublicKey().toRawBytes()).digest('hex') });
}
console.log(JSON.stringify(vectors, null, 2));
