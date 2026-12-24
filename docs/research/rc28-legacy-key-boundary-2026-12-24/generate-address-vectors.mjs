import fs from 'node:fs';
import {secp256k1,hash160,encodeBase58Address,encodePrivateKeyWif,hexToBin,binToHex} from './bitauth/libauth/build/index.js';
import {PrivateKey,KeyType,Bytes} from './wharfkit/antelope/lib/antelope.m.js';
const vecs=[];
for(const key of ['0000000000000000000000000000000000000000000000000000000000000001','0000000000000000000000000000000000000000000000000000000000000007','fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140']){
 const secret=hexToBin(key), compressed=secp256k1.derivePublicKeyCompressed(secret), uncompressed=secp256k1.derivePublicKeyUncompressed(secret);
 if(typeof compressed==='string'||typeof uncompressed==='string')throw Error('Unexpected invalid synthetic key');
 const digest=hash160(compressed), redeem=new Uint8Array([0,20,...digest]);
 const pub=new PrivateKey(KeyType.K1,Bytes.from(key)).toPublic();
 for(const net of ['mainnet','testnet']){
  const type=net==='mainnet'?'p2pkh':'p2pkhTestnet', scriptType=net==='mainnet'?'p2sh20':'p2sh20Testnet';
  vecs.push({key,net,compressedPub:binToHex(compressed),uncompressedPub:binToHex(uncompressed),
   address:encodeBase58Address(type,digest), uncompressedAddress:encodeBase58Address(type,hash160(uncompressed)),
   nested:encodeBase58Address(scriptType,hash160(redeem)),wif:encodePrivateKeyWif(secret,net),uncompressedWif:encodePrivateKeyWif(secret,net+'Uncompressed'),eos:pub.toLegacyString()});
 }
}
fs.writeFileSync(process.argv[2],JSON.stringify(vecs,null,2)+'\n');
