import {verifyReview} from './verify-review.mjs';
import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {Transaction, Wallet, decodeRlp, recoverAddress} from 'ethers';

const wallet = new Wallet('0x' + '46'.repeat(32)); // public EIP-155 test key
const chainIds = ['1', '50', '1073741805', '1073741806', '2147483648', '4294967296',
  '9007199254740993', '9223372036854775808', '18446744073709551615'];

function canonicalData(input, chainId = BigInt(input.chainId)) {
  const request = {type:input.type, chainId, nonce:Number(input.nonce),
    gasLimit:BigInt(input.gasLimit), to:input.to, value:BigInt(input.value), data:input.data};
  if (input.type === 0) request.gasPrice = BigInt(input.gasPrice);
  else {
    request.maxFeePerGas = BigInt(input.maxFeePerGas);
    request.maxPriorityFeePerGas = BigInt(input.maxPriorityFeePerGas);
  }
  return request;
}

async function fixtures() {
  const inputs = chainIds.map(chainId => ({type:0, chainId, nonce:'9', gasPrice:'20000000000', gasLimit:'21000',
    to:'0x3535353535353535353535353535353535353535', value:'1000000000000000000', data:'0x'}));
  inputs.push({type:0, chainId:'4294967296', nonce:'17', gasPrice:'12345000000', gasLimit:'400000',
    to:null, value:'0', data:'0x60006000'});
  inputs.push({type:2, chainId:'9007199254740993', nonce:'3', maxFeePerGas:'6000000000',
    maxPriorityFeePerGas:'1000000000', gasLimit:'55000', to:'0x00000000000000000000000000000000000000ab',
    value:'1234', data:'0x123456'});
  const vectors=[];
  for(const input of inputs) {
    const raw = await wallet.signTransaction(canonicalData(input));
    const tx = Transaction.from(raw);
    const expected = {raw:raw.slice(2), hash:tx.hash, sender:tx.from, unsigned:tx.unsignedSerialized};
    if(input.type===0){
      expected.v=BigInt(decodeRlp(raw)[6]).toString();
      assert.equal(BigInt(expected.v),BigInt(input.chainId)*2n+35n+BigInt(tx.signature.yParity));
    }
    vectors.push({input,expected});
  }
  // EIP-155's published chain-1 fixture must still match the independent SDK.
  assert.equal(vectors[0].expected.raw,
    'f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83');
  return vectors;
}

function verify(v, result) {
  const {input,expected}=v;
  assert.equal(result.raw,expected.raw);
  assert.equal(result.hash,expected.hash);
  const tx=Transaction.from('0x'+result.raw);
  assert.equal(tx.type,input.type);
  assert.equal(tx.chainId,BigInt(input.chainId));
  assert.equal(tx.from,expected.sender);
  assert.equal(recoverAddress(tx.unsignedHash,tx.signature),expected.sender);
  assert.equal(tx.unsignedSerialized,expected.unsigned);
  const other=BigInt(input.chainId)===1n?2n:1n;
  const otherUnsigned=Transaction.from(canonicalData(input,other));
  assert.notEqual(otherUnsigned.unsignedHash,tx.unsignedHash);
  assert.notEqual(recoverAddress(otherUnsigned.unsignedHash,tx.signature),expected.sender);
  if(input.type===0) {
    const vField=decodeRlp('0x'+result.raw)[6];
    assert.equal(BigInt(vField),BigInt(expected.v));
    assert.equal(tx.signature.networkV,BigInt(expected.v));
    if(BigInt(input.chainId)===(1n<<64n)-1n) assert(BigInt(vField)>(1n<<64n)-1n);
    // Re-serialization with a different EIP-155 chain ID is refused by the reference SDK.
    assert.throws(()=>Transaction.from({...canonicalData(input,other),signature:tx.signature}).serialized);
  }
}

const args=new Map();
for(let i=2;i<process.argv.length;i+=2) args.set(process.argv[i],process.argv[i+1]);
const vectors=await fixtures();
if(args.has('--fixtures')) writeFileSync(args.get('--fixtures'),JSON.stringify({vectors},null,2)+'\n');
const command=args.has('--classpath')?['java','-cp',readFileSync(args.get('--classpath'),'utf8').trim(),
  'org.consenlabs.tokencore.wallet.transaction.EthereumLegacyInteropDriver']
  :args.has('--driver')?[args.get('--driver')]:null;
if(command){
  const [bin,...cliArgs]=command;
  for(const v of vectors){
    const child=spawnSync(bin,cliArgs,{input:JSON.stringify({...v.input,key:'46'.repeat(32)}),
      encoding:'utf8',timeout:20000});
    if(child.error||child.status!==0) throw new Error(String(child.error||child.stderr||child.status));
    verify(v,JSON.parse(child.stdout));
    console.log(v.input.type===0?'EIP-155':'EIP-1559',v.input.chainId,'raw/hash/sender and chain binding verified');
  }
}
if(args.has('--classpath')) verifyReview(readFileSync(args.get('--classpath'),'utf8').trim());
