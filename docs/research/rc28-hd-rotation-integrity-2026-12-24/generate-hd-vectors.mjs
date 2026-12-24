import fs from 'node:fs';
import {deriveHdPrivateNodeFromBip39Mnemonic,deriveHdPath,deriveHdPublicNode,encodeHdPrivateKey,encodeHdPublicKey,secp256k1,hash160,hash256,sha256,hmacSha256,binToHex,binToBase58,encodeBase58Address} from './bitauth/libauth/build/index.js';
import {PrivateKey,KeyType,Bytes} from './wharfkit/antelope/lib/antelope.m.js';
import {keccak_256} from './noble/hashes/sha3.js';
const mnemonic='abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const root=deriveHdPrivateNodeFromBip39Mnemonic(mnemonic);
const derive=path=>deriveHdPath(root,path), pub=node=>secp256k1.derivePublicKeyCompressed(node.privateKey);
const xprv=(node,network)=>encodeHdPrivateKey({node,network}).hdPrivateKey;
const xpub=(node,network)=>encodeHdPublicKey({node:deriveHdPublicNode(node),network}).hdPublicKey;
const hd=[];
for(const network of ['mainnet','testnet']){
 for(const nested of [false,true]){
  const coin=network==='mainnet'?0:1;
  const path=`m/${nested?49:44}'/${coin}'/0'`, account=derive(path), addresses={};
  for(const index of [0,1,7]){
   const digest=hash160(pub(derive(path+'/0/'+index)));
   const type=nested?(network==='mainnet'?'p2sh20':'p2sh20Testnet'):(network==='mainnet'?'p2pkh':'p2pkhTestnet');
   const payload=nested?hash160(new Uint8Array([0,20,...digest])):digest;
   addresses[index]=encodeBase58Address(type,payload);
  }
  hd.push({network,nested,path,xprv:xprv(account,network),xpub:xpub(account,network),addresses,
     firstPrivate:binToHex(derive(path+'/0/0').privateKey)});
 }
}
const v3=[];
for(const [chain,path] of [['ETHEREUM',"m/44'/60'/0'/0/0"],['TRON',"m/44'/195'/0'/0/0"],['FILECOIN',"m/44'/461'/0'/0/0"]]){
 let raw=derive(path).privateKey, key=binToHex(raw), address='';
 if(chain==='ETHEREUM') address=binToHex(keccak_256(secp256k1.derivePublicKeyUncompressed(raw).slice(1)).slice(12));
 v3.push({chain,path,key,address});
}
const eos=[];
for(const path of ["m/44'/194'/0'/0/0","m/48'/4'/0'/0'/0'","m/48'/4'/1'/0'/0'"]){
 const key=binToHex(derive(path).privateKey);
 eos.push({path,key,publicKey:new PrivateKey(KeyType.K1,Bytes.from(key)).toPublic().toLegacyString()});
}
const identities=[];
for(const network of ['MAINNET','TESTNET']){
 const main=network==='MAINNET', enc=new TextEncoder();
 const backup=hmacSha256(root.privateKey,enc.encode(main?'Automatic Backup Key Mainnet':'Automatic Backup Key Testnet'));
 const authentication=hmacSha256(backup,enc.encode('Authentication Key')), encryption=hmacSha256(backup,enc.encode('Encryption Key'));
 const hash=hash160(secp256k1.derivePublicKeyCompressed(authentication));
 // Historical IdentityKeystore metadata has null chainType: MetaUtil selects
 // mainnet xprv and address header for both; the identity salt is network-specific.
 const identifierPayload=new Uint8Array([0x0f,0xdc,0x0c,0,2,...hash]);
 const identifier=binToBase58(new Uint8Array([...identifierPayload,...hash256(identifierPayload).slice(0,4)]));
 const ipfsId=binToBase58(new Uint8Array([0x12,0x20,...sha256.hash(secp256k1.derivePublicKeyUncompressed(encryption))]));
 identities.push({network,xprv:xprv(root,'mainnet'),identifier,ipfsId});
}
const alterAccount=derive("m/44'/1'/1'");
const evmAlt=derive("m/44'/60'/0'/0/1").privateKey;
const altered={evmPath:"m/44'/60'/0'/0/1",evmAddress:binToHex(keccak_256(secp256k1.derivePublicKeyUncompressed(evmAlt).slice(1)).slice(12)),path:"m/44'/1'/1'",xpub:xpub(alterAccount,'testnet'),firstAddress:encodeBase58Address('p2pkhTestnet',hash160(pub(derive("m/44'/1'/1'/0/0"))))};
fs.writeFileSync(process.argv[2],JSON.stringify({mnemonic,hd,v3,eos,identities,altered},null,2)+'\n');
