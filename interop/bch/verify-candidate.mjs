import fs from 'node:fs';
import assert from 'node:assert/strict';
import {decodeTransaction, hexToBin, hashTransaction, createVirtualMachineBCH2023}
  from '@bitauth/libauth';

const expected=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
const actual=JSON.parse(fs.readFileSync(process.argv[3],'utf8'));
const vm=createVirtualMachineBCH2023(true);
assert.equal(Object.keys(actual).length,expected.vectors.length);
for(const v of expected.vectors){
  const label=v.case.label;
  assert.equal(actual[label],v.hex);
  const bytes=hexToBin(actual[label]);
  assert.equal(hashTransaction(bytes),v.txid);
  const tx=decodeTransaction(bytes);
  assert.notEqual(typeof tx,'string');
  const sourceOutputs=v.case.refs.map(r=>({lockingBytecode:hexToBin(v.senderScript),valueSatoshis:BigInt(r[2])}));
  assert.equal(vm.verify({transaction:tx,sourceOutputs}),true);
  assert.equal(tx.outputs.reduce((s,o)=>s+o.valueSatoshis,0n)+BigInt(v.case.fee),
    sourceOutputs.reduce((s,o)=>s+o.valueSatoshis,0n));
  const wrongValue=sourceOutputs.map(o=>({...o}));
  wrongValue.at(-1).valueSatoshis+=1n;
  assert.match(vm.verify({transaction:tx,sourceOutputs:wrongValue}),/input index 0:.*signature verification/);
  // CashTokens-aware VM: a caller who omits token metadata still cannot produce a valid
  // native-only signature spending that real token-bearing source output.
  const hiddenToken=sourceOutputs.map(o=>({...o}));
  hiddenToken.at(-1).token={amount:1n,category:new Uint8Array(32).fill(0x72)};
  assert.match(vm.verify({transaction:tx,sourceOutputs:hiddenToken}),/input index 0:.*signature verification/);
  console.log(label+': actual JAR BCH VM standard validation passed; changed prevout value/token metadata refused');
}
