import fs from 'node:fs';
import assert from 'node:assert/strict';
import {
  hash160, hash256, binToHex, hexToBin, secp256k1, encodeCashAddress, CashAddressType,
  encodeLockingBytecodeP2pkh, encodeLockingBytecodeP2sh20, encodeLockingBytecodeP2sh32,
  encodeDataPush, generateSigningSerializationBCH, encodeTransaction, hashTransaction,
  createVirtualMachineBCH2023, decodeTransaction, decodeCashAddress
} from '@bitauth/libauth';

// Public scalar fixture only. No actual source transactions or assets.
const key = Uint8Array.from([...Array(31).fill(0),2]);
const destinationKey=Uint8Array.from([...Array(31).fill(0),3]);
const pub = secp256k1.derivePublicKeyCompressed(key);
const recipientPub = secp256k1.derivePublicKeyCompressed(destinationKey);
const SIGHASH=0x61;
const senderHash=hash160(pub);
const senderScript=encodeLockingBytecodeP2pkh(senderHash);
const hashA='1234567890abcdef'.repeat(4), hashB='fe0123456789abcd'.repeat(4);
const vm=createVirtualMachineBCH2023(true);
const concat=(...parts)=>Uint8Array.from(parts.flatMap(a=>[...a]));
const cashAddr=(prefix,type,payload)=>encodeCashAddress({prefix,type,payload}).address;
const cases=[
 {label:'exact',prefix:'bitcoincash',target:'p2pkh',refs:[[hashA,7,100000]],amount:99000,fee:1000},
 {label:'change',prefix:'bchtest',target:'p2pkh',refs:[[hashB,0,50000],[hashA,12,95000]],amount:120000,fee:1500},
 {label:'script20',prefix:'bitcoincash',target:'p2sh20',refs:[[hashA,4,100000]],amount:90000,fee:1200},
 {label:'script32',prefix:'bchreg',target:'p2sh32',refs:[[hashA,0xffffffff-1,100000],[hashB,1,200000]],amount:280000,fee:2000},
];
function fixture(c) {
 const recipientHash=c.target==='p2pkh'?hash160(recipientPub):
    c.target==='p2sh20'?new Uint8Array(20).fill(0x42):new Uint8Array(32).fill(0xa7);
 const targetScript=c.target==='p2pkh'?encodeLockingBytecodeP2pkh(recipientHash):
    c.target==='p2sh20'?encodeLockingBytecodeP2sh20(recipientHash):encodeLockingBytecodeP2sh32(recipientHash);
 const sender=cashAddr(c.prefix,CashAddressType.p2pkh,senderHash);
 const recipient=cashAddr(c.prefix,c.target==='p2pkh'?CashAddressType.p2pkh:CashAddressType.p2sh,recipientHash);
 const total=c.refs.reduce((s,r)=>s+r[2],0),change=total-c.amount-c.fee;
 const sourceOutputs=c.refs.map(r=>({lockingBytecode:senderScript,valueSatoshis:BigInt(r[2])}));
 const transaction={version:2,locktime:0,inputs:c.refs.map(([txid,index])=>({
   outpointTransactionHash:hexToBin(txid),outpointIndex:index,sequenceNumber:0xffffffff,unlockingBytecode:new Uint8Array()
 })),outputs:[{lockingBytecode:targetScript,valueSatoshis:BigInt(c.amount)}]};
 if(change)transaction.outputs.push({lockingBytecode:senderScript,valueSatoshis:BigInt(change)});
 const preimages=[];
 for(let i=0;i<transaction.inputs.length;i++){
   const preimage=generateSigningSerializationBCH({transaction,sourceOutputs,inputIndex:i},
    {coveredBytecode:senderScript,signingSerializationType:Uint8Array.of(SIGHASH)});
   preimages.push(binToHex(preimage));
   const sig=secp256k1.signMessageHashDER(key,hash256(preimage));
   assert.ok(sig instanceof Uint8Array);
   transaction.inputs[i].unlockingBytecode=concat(encodeDataPush(concat(sig,Uint8Array.of(SIGHASH))),encodeDataPush(pub));
 }
 assert.equal(vm.verify({transaction,sourceOutputs}),true);
 const raw=encodeTransaction(transaction),decoded=decodeTransaction(raw);
 assert.equal(vm.verify({transaction:decoded,sourceOutputs}),true);
 const bad=sourceOutputs.map(o=>({...o}));
 bad.at(-1).valueSatoshis+=1n; // incorrect value anywhere invalidates ALL-UTXOS signature, even if still funded
 assert.notEqual(vm.verify({transaction:decoded,sourceOutputs:bad}),true);
 assert.equal(decodeCashAddress(sender).prefix,c.prefix);
 return {case:c,sender,recipient,senderScript:binToHex(senderScript),recipientScript:binToHex(targetScript),
   change,hex:binToHex(raw),txid:hashTransaction(raw),preimages};
}
const vectors=cases.map(fixture);
const reserved={
  tokenAddress:cashAddr('bitcoincash',CashAddressType.p2pkhWithTokens,senderHash),
  tokenScriptAddress:cashAddr('bitcoincash',CashAddressType.p2shWithTokens,new Uint8Array(32).fill(0x56))
};
const output={source:'libauth 3.0.0 BCH 2023 VM standard mode',vectors,reserved};
const text=JSON.stringify(output,null,2)+'\n';
if(process.argv[2])fs.writeFileSync(process.argv[2],text);else process.stdout.write(text);
