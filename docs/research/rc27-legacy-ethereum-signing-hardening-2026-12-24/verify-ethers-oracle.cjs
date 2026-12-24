'use strict';
// Execute locally against the already integrity-checked ethers npm package.
// Known fixture scalars and prehashes only; no transaction or RPC.
const fs=require('node:fs');
const assert=require('node:assert/strict');
const path=require('node:path');
const ethers=process.argv[2]?require(path.resolve(process.argv[2])):require('ethers');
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
const rows = [];
const old=process.argv[3]?new Map(fs.readFileSync(process.argv[3],'utf8').trimEnd().split('\n').map(l=>l.split('\t'))):null;
let oldRecovered=0, unchanged=0, standardBoundaryChanges=0;
for (const [i,secret] of keys.entries()) {
 const key=new ethers.SigningKey('0x'+secret);
 for(const [j,digestHex] of digests.entries()){
  const digest='0x'+digestHex, signature=key.sign(digest).serialized;
  assert.equal(ethers.SigningKey.recoverPublicKey(digest,signature),key.publicKey);
  if(j===4)assert.equal(signature,key.sign('0x'+digests[0]).serialized);
  for(const representation of ['compressed','uncompressed']){
   const label=`key-${i}-digest-${j}-${representation}`;
   const bytes=signature.slice(2);
   if(old){
    const previous=old.get(label);
    assert.ok(previous,label);
    assert.equal(ethers.SigningKey.recoverPublicKey(digest,'0x'+previous),key.publicKey);
    oldRecovered++;
    if(previous===bytes){assert.notEqual(j,4); unchanged++;}
    else {assert.equal(j,4); standardBoundaryChanges++;}
   }
   rows.push(label+'\t'+bytes);
  }
 }
}
assert.equal(rows.length,36);
if(old) {
 assert.equal(old.size,36);
 assert.equal(unchanged,30);
 assert.equal(standardBoundaryChanges,6);
 assert.equal(oldRecovered,36);
}
process.stdout.write(rows.join('\n')+'\n');
process.stderr.write(JSON.stringify({selfReportedEthers:ethers.version,rows:rows.length,oldRecovered,unchanged,standardBoundaryChanges})+'\n');
