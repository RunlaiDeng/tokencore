import {PrivateKey,KeyType,Bytes,Checksum256,Signature} from '@wharfkit/antelope';
import assert from 'node:assert/strict';
// Four arbitrary bytes, not a serialized transaction; only the legacy digest-wrapper contract.
const opaque=Uint8Array.from([1,2,3,255]);
const chain=new Uint8Array(32).fill(0xa5);
const digest=Checksum256.hash(Bytes.from(chain).appending(Bytes.from(opaque)).appending(Bytes.from(new Uint8Array(32))));
const id=Checksum256.hash(Bytes.from(opaque));
const keys=[7,11].map(i=>new PrivateKey(KeyType.K1,Bytes.from(i.toString(16).padStart(64,'0'))));
const sigs=keys.map(k=>k.signDigest(digest).toString());
for (const [i,sig] of sigs.entries()) {
 const parsed=Signature.from(sig);
 assert.ok(parsed.verifyDigest(digest,keys[i].toPublic()));
 assert.ok(parsed.recoverDigest(digest).equals(keys[i].toPublic()));
}
console.log(['opaque-id',id.toString()].join('\t'));
console.log(['wrapper-digest',digest.toString()].join('\t'));
for(const [i,s] of sigs.entries())console.log(['signature-'+i,s].join('\t'));
