import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {Wallet,Transaction,TypedDataEncoder,verifyTypedData,verifyMessage,recoverAddress,
  SigningKey,Signature,concat,getBytes,hexlify,keccak256,sha256,ripemd160,toUtf8Bytes,encodeBase58,
  decryptKeystoreJsonSync} from 'ethers';
import {blake2b} from '@noble/hashes/blake2b';

const fixtureKeys = [
  '0'.repeat(63)+'1',
  'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140',
];
const typed = {types:{EIP712Domain:[{name:'name',type:'string'}],
  Fixture:[{name:'label',type:'string'},{name:'count',type:'uint8'}]},
  primaryType:'Fixture',domain:{name:'SEC 1 fixture'},message:{label:'public boundary vector',count:12}};
const types={Fixture:typed.types.Fixture};
const message='offline SEC 1 boundary fixture';
const password='public example only';
const to='0x0000000000000000000000000000000000000021';
const args=new Map();
for(let i=2;i<process.argv.length;i+=2) args.set(process.argv[i],process.argv[i+1]);
const command=args.has('--classpath')?['java','-cp',readFileSync(args.get('--classpath'),'utf8').trim(),
  'org.consenlabs.tokencore.wallet.Secp256k1InteropDriver']:args.has('--driver')?[args.get('--driver')]:null;
if(!command) throw new Error('Pass --classpath or --driver for the packed SDK');
const [bin,...cliArgs]=command;
const hex=s=>'0x'+s;
const bytes=(hexString)=>getBytes(hexString);
const prefixTrim=address=>address.toLowerCase().slice(2);
const base64=s=>new Uint8Array(Buffer.from(s,'base64'));
const littleVarint=n=>{
  let v=BigInt(n);
  const output=[];
  while(v>127n){output.push(Number((v&127n)|128n));v>>=7n;}
  output.push(Number(v));
  return Uint8Array.from(output);
};
function frame(tag,c) {return bytes(concat([littleVarint(tag),littleVarint(c.length),c]));}
function readTxRaw(input) {
  const arrays=[];
  let i=0;
  const pullVarint=()=>{
    let n=0,k=0;
    for(;i<input.length&&k<21;k+=7) {
      const item=input[i++]; n+=(item&127)*(2**k);
      if((item&128)===0) return n;
    }
    throw new Error('bad fixture varint');
  };
  for(const tag of [10,18,26]){
    assert.equal(pullVarint(),tag);
    const n=pullVarint(),end=i+n;
    assert(end<=input.length);
    arrays.push(input.subarray(i,end)); i=end;
  }
  assert.equal(i,input.length);
  return arrays;
}
function rsv(value) {
  const input=bytes(hex(value));
  assert.equal(input.length,65);
  return Signature.from({r:hexlify(input.subarray(0,32)),s:hexlify(input.subarray(32,64)),yParity:input[64]});
}
function compareRS(a,b){
  assert.equal(BigInt(a.r),BigInt(b.r));
  assert.equal(BigInt(a.s),BigInt(b.s));
}
function decodeDer(input){
  const b=bytes(hex(input));
  assert.equal(b[0],48); assert.equal(b.length,b[1]+2);
  let pos=2;
  const num=()=>{
    assert.equal(b[pos++],2);
    const len=b[pos++],end=pos+len;
    assert(len>0 && end<=b.length);
    const v=BigInt(hexlify(b.subarray(pos,end))); pos=end; return v;
  };
  const r=num(),s=num(); assert.equal(pos,b.length); return {r,s};
}

for (let i=0;i<fixtureKeys.length;i++){
  const key=fixtureKeys[i];
  const wallet=new Wallet(hex(key));
  const label=i===0?'d=1':'d=n-1';
  const result=spawnSync(bin,cliArgs,{input:JSON.stringify({key:(i===0?'0X':'')+key,typed}),encoding:'utf8',timeout:45000});
  if(result.error||result.status!==0) throw new Error(String(result.error||result.stderr||result.status));
  const j=JSON.parse(result.stdout);
  const address=prefixTrim(wallet.address);
  for(const field of ['ethereum','ethereumText','messageRecovery','restored']) assert.equal(j[field],address,label+field);
  assert.equal(decryptKeystoreJsonSync(JSON.stringify(j.exported),password).privateKey,wallet.privateKey);
  const digest=keccak256(toUtf8Bytes(message));
  assert.equal(hex(j.messageSignature),wallet.signingKey.sign(digest).serialized);
  assert.equal(recoverAddress(digest,hex(j.messageSignature)),wallet.address);
  assert.equal(hex(j.personalSignature),wallet.signMessageSync(message));
  assert.equal(verifyMessage(message,hex(j.personalSignature)),wallet.address);
  assert.equal(hex(j.typedSignature),await wallet.signTypedData(typed.domain,types,typed.message));
  assert.equal(verifyTypedData(typed.domain,types,typed.message,hex(j.typedSignature)),wallet.address);
  assert.equal(recoverAddress(TypedDataEncoder.hash(typed.domain,types,typed.message),hex(j.typedSignature)),wallet.address);
  const common={chainId:50,nonce:3,gasLimit:21000,to,value:12,data:'0x'};
  for(const [label,tx] of [['legacy',{...common,type:0,gasPrice:4000000000n}],
    ['modern',{...common,type:2,maxFeePerGas:4000000000n,maxPriorityFeePerGas:100000000n}]]){
    const raw=await wallet.signTransaction(tx);
    assert.equal(hex(j[label+'Raw']),raw);
    assert.equal(hex(j[label+'VaultRaw']),raw);
    assert.equal(j[label+'Hash'],Transaction.from(raw).hash);
    assert.equal(Transaction.from(raw).from,wallet.address);
  }
  console.log(label,'Ethereum address, raw/encrypted signing, import/export, EIP-191/712/155/1559 verified');

  const uncompressed=bytes(SigningKey.computePublicKey(hex(key),false));
  const compressed=SigningKey.computePublicKey(hex(key),true);
  const hash160=ripemd160(sha256(compressed));
  assert.equal(hex(j.bitcoinPublic),compressed);
  assert.equal(hex(j.bitcoinPayload),hash160);
  compareRS(decodeDer(j.bitcoinDer),wallet.signingKey.sign(sha256(toUtf8Bytes(message))));
  assert.equal(hex(j.cosmosPayload),hash160);
  const cosmos=base64(j.cosmosRaw);
  const [body,auth,cosmosSig]=readTxRaw(cosmos);
  const signDoc=concat([frame(10,body),frame(18,auth),frame(26,toUtf8Bytes('cosmos-offline-1')),
    Uint8Array.of(32),littleVarint(11)]);
  assert.equal(j.cosmosHash,sha256(cosmos).slice(2).toUpperCase());
  const cosmosReference=wallet.signingKey.sign(sha256(signDoc));
  assert.equal(hexlify(cosmosSig),concat([cosmosReference.r,cosmosReference.s]));
  console.log(label,'Cosmos direct signature and native Bitcoin address/DER verified');

  const filePayload=concat([Uint8Array.of(1),blake2b(uncompressed,{dkLen:20})]);
  assert.equal(hex(j.filePayload),filePayload);
  assert(j.fileVaultAddress.startsWith('f1') && j.fileVaultAddress.endsWith('='));
  const cid=concat(['0x0171a0e40220',blake2b(bytes(hex(j.fileUnsigned)),{dkLen:32})]);
  const fileDigest=hexlify(blake2b(bytes(cid),{dkLen:32}));
  assert.equal(hex(j.fileDigest),fileDigest);
  assert.equal(rsv(j.fileSig).serialized,wallet.signingKey.sign(fileDigest).serialized);
  assert.equal(recoverAddress(fileDigest,rsv(j.fileSig)),wallet.address);
  const tronBody='0x41'+address;
  const tron=encodeBase58(concat([tronBody,sha256(sha256(tronBody)).slice(0,10)]));
  assert.equal(j.tronAddress,tron);
  assert.equal(j.tronVaultAddress,tron);
  assert.equal(hex(j.tronHash),sha256(hex(j.tronUnsigned)));
  assert.equal(recoverAddress(hex(j.tronHash),rsv(j.tronSig)),wallet.address);
  console.log(label,'Filecoin and prepared TRON address/digest/recovery verified');
}
