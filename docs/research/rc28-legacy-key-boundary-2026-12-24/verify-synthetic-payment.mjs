import fs from 'node:fs';
import assert from 'node:assert/strict';
import {decodeTransaction,encodeTransaction,hexToBin,binToHex,hash160,hash256,secp256k1} from './bitauth/libauth/build/index.js';
const f=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
const payment=JSON.parse(fs.readFileSync(process.argv[3],'utf8'));
const sender=f[1],receiver=f[3], raw=hexToBin(payment.signedTx),tx=decodeTransaction(raw);
assert.notEqual(typeof tx,'string');
assert.equal(tx.inputs.length,1);assert.equal(tx.outputs.length,2);
assert.equal(binToHex(tx.inputs[0].outpointTransactionHash),'5a'.repeat(32));
assert.equal(tx.inputs[0].outpointIndex,17);
assert.equal(tx.outputs[0].valueSatoshis,4000n);
assert.equal(tx.outputs[1].valueSatoshis,17500n);
const lock=pub=>new Uint8Array([0x76,0xa9,20,...hash160(hexToBin(pub)),0x88,0xac]);
assert.equal(binToHex(tx.outputs[0].lockingBytecode),binToHex(lock(receiver.compressedPub)));
assert.equal(binToHex(tx.outputs[1].lockingBytecode),binToHex(lock(sender.compressedPub)));
const unlocking=tx.inputs[0].unlockingBytecode,sigLength=unlocking[0];
assert.equal(unlocking[sigLength],1);
const der=unlocking.slice(1,sigLength),publicKey=unlocking.slice(sigLength+2);
assert.equal(unlocking[sigLength+1],33);
assert.equal(binToHex(publicKey),sender.compressedPub);
const unsigned={...tx,inputs:[{...tx.inputs[0],unlockingBytecode:lock(sender.compressedPub)}]};
const digest=hash256(new Uint8Array([...encodeTransaction(unsigned),1,0,0,0]));
assert(secp256k1.verifySignatureDERLowS(der,publicKey,digest));
assert.equal(binToHex(hash256(raw).reverse()),payment.txid);
console.log(JSON.stringify({verified:true,txid:payment.txid,signatureHash:binToHex(digest),
  reviewedSyntheticOutpoint:true,recipientOutput:4000,changeOutput:17500,fee:500,
  lowS:true,networkUse:false},null,2));
