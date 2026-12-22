import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import * as btc from 'bitcoinjs-lib';
import * as secp from 'tiny-secp256k1';

btc.initEccLib(secp);
const key = Buffer.alloc(32); key[31] = 1; // deliberately public fixture key
const internal = btc.toXOnly(secp.pointFromScalar(key, true));
const tap = btc.payments.p2tr({internalPubkey:internal, network:btc.networks.regtest});
const wpkh = btc.payments.p2wpkh({pubkey:secp.pointFromScalar(key, true), network:btc.networks.regtest});
const script = Buffer.from(tap.output);
const hex = bytes => Buffer.from(bytes).toString('hex');

function make(prev, outputs) {
  const psbt = new btc.Psbt({network:btc.networks.regtest});
  psbt.setVersion(2); psbt.setLocktime(0);
  prev.forEach((p,i)=>psbt.addInput({hash:p.txid,index:p.vout,sequence:0xffff_fffd-i,
    witnessUtxo:{script:Buffer.from(p.script,'hex'),value:BigInt(p.sats)},tapInternalKey:internal}));
  for (const output of outputs) psbt.addOutput(output);
  const unsigned = btc.Transaction.fromBuffer(psbt.data.globalMap.unsignedTx.toBuffer());
  const scripts = prev.map(x=>Buffer.from(x.script,'hex'));
  const amounts = prev.map(x=>BigInt(x.sats));
  const digests = prev.map((_,i)=>hex(unsigned.hashForWitnessV1(i,scripts,amounts,btc.Transaction.SIGHASH_DEFAULT)));
  const fee = amounts.reduce((a,b)=>a+b,0n) - outputs.reduce((a,b)=>a+b.value,0n);
  return {psbt:psbt.toHex(), unsigned:unsigned.toHex(), prev, digests, txid:unsigned.getId(), fee:fee.toString()};
}

function fixtures() {
  const prev = [111111n,222222n,333333n,444444n].map((sats,i)=>({
    txid:Buffer.from(Array.from({length:32},(_,j)=>(21+17*i+j)%256)).toString('hex'),
    vout:3-i,sats:sats.toString(),script:hex(script)}));
  return {
    two:make(prev.slice(0,2), [{script,value:200000n},{script:wpkh.output,value:130833n}]),
    four:make(prev, [{script,value:500000n},{script,value:605110n}])
  };
}

function properties(v,prefix='') {
  const out=[];
  const set=(k,value)=>{out.push(prefix+k+'='+value);};
  for(const k of ['psbt','unsigned','txid','fee']) set(k,v[k]);
  set('count',v.prev.length);
  v.prev.forEach((p,i)=>{
    for(const k of ['txid','vout','sats','script']) set(`input.${i}.${k}`,p[k]);
    set(`input.${i}.digest`,v.digests[i]);
  });
  return out.join('\n')+'\n';
}

function verify(v, [raw, txid, fee]) {
  assert.equal(txid,v.txid);
  assert.equal(fee,v.fee);
  const signed=btc.Transaction.fromHex(raw);
  const reviewed=btc.Transaction.fromHex(v.unsigned);
  assert.equal(signed.getId(),reviewed.getId());
  assert.equal(signed.ins.length,v.prev.length);
  const scripts=v.prev.map(p=>Buffer.from(p.script,'hex'));
  const amounts=v.prev.map(p=>BigInt(p.sats));
  for(const [i,input] of signed.ins.entries()) {
    assert.equal(input.witness.length,1);
    assert.equal(input.witness[0].length,64);
    const digest=signed.hashForWitnessV1(i,scripts,amounts,btc.Transaction.SIGHASH_DEFAULT);
    assert.equal(hex(digest),v.digests[i]);
    assert(secp.verifySchnorr(digest,scripts[i].subarray(2),input.witness[0]),`input ${i} witness`);
    const changed=[...amounts]; changed[(i+1)%amounts.length]+=1n;
    assert(!secp.verifySchnorr(signed.hashForWitnessV1(i,scripts,changed,btc.Transaction.SIGHASH_DEFAULT),
      scripts[i].subarray(2),input.witness[0]));
  }
}

function runJava(v, command) {
  const [file,...args] = command;
  const response=spawnSync(file,args,{input:properties(v)+'scalar='+hex(key)+'\n',encoding:'utf8',timeout:20000});
  if (response.error || response.status !== 0) throw new Error(String(response.error || response.stderr || response.status));
  const result=response.stdout.trim().split('\n');
  assert.equal(result.length,3);
  verify(v,result);
  return result[0];
}

const opts=new Map();
for(let i=2;i<process.argv.length;i+=2) opts.set(process.argv[i],process.argv[i+1]);
if(opts.has('--write-address')) writeFileSync(opts.get('--write-address'),tap.address+'\n');
if(opts.has('--fixtures')){
  const file=Object.entries(fixtures()).map(([name,v])=>properties(v,name+'.')).join('\n');
  writeFileSync(opts.get('--fixtures'), '# Synthetic Bitcoin SDK fixtures; never fund these keys on a public network.\n'+file);
}
const cmd=opts.has('--classpath')?['java','-cp',readFileSync(opts.get('--classpath'),'utf8').trim(),'org.consenlabs.tokencore.bitcoin.BitcoinPsbtInteropDriver']
  : opts.has('--driver') ? [opts.get('--driver')] : null;
if(cmd) {
  for(const [name,v] of Object.entries(fixtures())){
    runJava(v,cmd);
    console.log(name,'inputs',v.prev.length,'unsigned bytes',v.unsigned.length/2,'fee',v.fee,'all witnesses independently verified');
  }
  if(opts.has('--regtest-prevouts')){
    const prev=JSON.parse(readFileSync(opts.get('--regtest-prevouts'),'utf8'));
    assert.equal(prev.length,4);
    for(const p of prev) assert.equal(p.script,hex(script));
    const sum=prev.reduce((a,b)=>a+BigInt(b.sats),0n);
    const v=make(prev,[{script,value:sum/2n},{script:wpkh.output,value:sum-sum/2n-5000n}]);
    assert(opts.has('--signed-regtest'));
    writeFileSync(opts.get('--signed-regtest'),runJava(v,cmd)+'\n');
  }
}
