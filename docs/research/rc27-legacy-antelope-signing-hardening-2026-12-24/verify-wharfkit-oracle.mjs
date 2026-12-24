import {PrivateKey,KeyType,Bytes,Checksum256,Signature} from '@wharfkit/antelope';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {secp256k1} from '@noble/curves/secp256k1.js';

const keys=[
 '0000000000000000000000000000000000000000000000000000000000000007',
 '000000000000000000000000000000000000000000000000000000000000000b',
 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140'
];
const digests=[
 '0000000000000000000000000000000000000000000000000000000000000000',
 '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f',
 'dfd1e3a445b168872a2ad7c44839237545d475df5945f36bdcb820a1711df712',
 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140',
 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141',
 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'
];
const order=BigInt('0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141');
const canonical=b=>!(b[0]&128)&&!(b[0]===0&&!(b[1]&128));
const integer=b=>BigInt('0x'+Buffer.from(b).toString('hex'));
function validate(text,digest,pub){
 const s=Signature.from(text);
 assert.equal(s.type,KeyType.K1);
 assert.equal(s.data.array.length,65);
 const v=s.data.array[0],r=s.data.array.subarray(1,33),ss=s.data.array.subarray(33);
 assert.ok(v>=31&&v<=34);
 assert.ok(canonical(r)&&canonical(ss));
 assert.ok(integer(r)>0n&&integer(r)<order);
 assert.ok(integer(ss)>0n&&integer(ss)<=order/2n);
 assert.ok(s.verifyDigest(digest,pub));
 assert.ok(s.recoverDigest(digest).equals(pub));
 assert.equal(s.toString(),text);
}
const before = process.argv[2] ? new Map(readFileSync(process.argv[2],'utf8').trimEnd().split('\n').map(x=>x.split('\t'))) : null;
const after = process.argv[3] ? new Map(readFileSync(process.argv[3],'utf8').trimEnd().split('\n').map(x=>x.split('\t'))) : null;
let matched=0,oldValid=0,unchanged=0,changed=0,retry=0;
const rows=[];
for(const [i,raw] of keys.entries()){
 const key=new PrivateKey(KeyType.K1,Bytes.from(raw));
 const wif=PrivateKey.from(key.toWif());
 const pub=key.toPublic();
 assert.ok(wif.toPublic().equals(pub));
 for(const [j,digestText] of digests.entries()){
  const digest=Checksum256.from(digestText);
  const expected=key.signDigest(digest).toString();
  const first=secp256k1.sign(digest.array,key.data.array,{
   prehash:false,format:'recovered',lowS:true,extraEntropy:new Uint8Array([1])
  });
  if(!canonical(first.subarray(1,33))||!canonical(first.subarray(33,65)))retry++;
  assert.equal(wif.signDigest(digest).toString(),expected);
  for(const mode of ['raw','wif']){
   const label=`key-${i}-digest-${j}-${mode}`;
   validate(expected,digest,pub);
   rows.push(label+'\t'+expected);
   if(before){
    const old=before.get(label);
    assert.ok(old,label);
    validate(old,digest,pub);oldValid++;
    if(old===expected)unchanged++;else changed++;
   }
   if(after){
    const actual=after.get(label);
    assert.equal(actual,expected,label);
    validate(actual,digest,pub);matched++;
   }
  }
 }
}
assert.equal(rows.length,36);
if(before)assert.equal(before.size,36);
if(after)assert.equal(after.size,36);
process.stdout.write(rows.join('\n')+'\n');
process.stderr.write(JSON.stringify({rows:rows.length,actualMatches:matched,oldVerified:oldValid,oldUnchanged:unchanged,oldChanged:changed,uniqueInputsNeedingCanonicalRetry:retry})+'\n');
