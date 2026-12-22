import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {TypedDataEncoder, Wallet, verifyTypedData} from 'ethers';

const wallet = new Wallet('0x' + '46'.repeat(32)); // public EIP-155 test key
const field = (name,type) => ({name,type});
const domainTypes = [field('name','string'),field('version','string'),field('chainId','uint256'),
  field('verifyingContract','address')];
const domain = {name:'Ether Mail',version:'1',chainId:1n,verifyingContract:'0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC'};
const address = '0x0000000000000000000000000000000000001234';
const maxU256 = (1n<<256n)-1n;
const minI256 = -(1n<<255n);
const maxI256 = (1n<<255n)-1n;
const textForm = v => JSON.parse(JSON.stringify(v,(_,val)=>typeof val==='bigint'?String(val):val));
const rawForm = v => JSON.stringify(v,(_,val)=>typeof val==='bigint'?JSON.rawJSON(String(val)):val);
const vectors = [];

async function add(label, primaryType, domain, domainFields, types, message, wireMode='raw') {
  assert.equal(TypedDataEncoder.from(types).primaryType,primaryType);
  const request = {types:{EIP712Domain:domainFields,...types},primaryType,domain,message};
  const wire = wireMode==='raw'?rawForm(request):JSON.stringify(textForm(request));
  const digest=TypedDataEncoder.hash(domain,types,message);
  const signature=await wallet.signTypedData(domain,types,message);
  assert.equal(verifyTypedData(domain,types,message,signature),wallet.address);
  vectors.push({label,wire,digest,signature,sender:wallet.address,domain,types,message});
}
await add('EIP-712 official Ether Mail','Mail',domain,domainTypes,{
  Person:[field('name','string'),field('wallet','address')],
  Mail:[field('from','Person'),field('to','Person'),field('contents','string')],
},{from:{name:'Cow',wallet:'0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826'},
  to:{name:'Bob',wallet:'0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB'},contents:'Hello, Bob!'});
assert.equal(vectors[0].digest,'0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2');
await add('legacy scalar text','Message',{name:'TestDomain'},[field('name','string')],
  {Message:[field('text','string')]},{text:'hello'});
await add('small exact numeric and Unicode','Message',{},[],
  {Message:[field('label','string'),field('amount','uint8'),field('balance','int8'),field('ok','bool')]},
  {label:'星际 🚀',amount:255,balance:-128,ok:true});
await add('unsigned and signed maximum-width raw integers','Bounds',
  {...domain,chainId:1n<<190n},domainTypes,
  {Bounds:[field('unsigned','uint256'),field('minimum','int256'),field('maximum','int256'),
    field('wide','uint72'),field('negative','int72')]},
  {unsigned:maxU256,minimum:minI256,maximum:maxI256,wide:1n<<70n,negative:-(1n<<70n)+1n});
await add('prefixed hexadecimal integers and all fixed-byte alignment','Hex',{},[],
  {Hex:[field('magnitude','uint256'),field('positive','int248'),field('id','bytes32'),
    field('marker','bytes1'),field('owner','address'),field('contents','bytes')]},
  {magnitude:'0x'+'ff'.repeat(32),positive:'0x000ff',id:'0x'+'12'.repeat(32),marker:'0xf1',owner:address,contents:'0x'});
const trailTypes = {
  ZPlan:[field('steps','Step[2][]'),field('checkpoints','int16[][2]'),field('digests','bytes3[]'),
    field('owners','address[2]'),field('empty','Item[]')],
  Step:[field('cost','uint256'),field('item','Item'),field('flags','bool[2]')],
  Item:[field('counter','int256'),field('payload','bytes')],
};
const trail = {
  steps:[
    [{cost:(1n<<64n)+1n,item:{counter:-9007199254740993n,payload:'0x00ff'},flags:[true,false]},
      {cost:17n,item:{counter:maxI256,payload:'0x1234'},flags:[false,true]}],
    [{cost:1n<<255n,item:{counter:minI256,payload:'0x'},flags:[false,false]},
      {cost:0n,item:{counter:0n,payload:'0xff'},flags:[true,true]}],
  ],
  checkpoints:[[-32768,32767],[]],digests:['0x000102','0x030405'],owners:[address,address],empty:[],
};
await add('struct arrays with nested fixed and dynamic dimensions','ZPlan',domain,domainTypes,trailTypes,trail);
await add('same struct arrays with lossless decimal strings','ZPlan',domain,domainTypes,trailTypes,trail,'text');
assert.equal(vectors[5].digest,vectors[6].digest);
assert.equal(vectors[5].signature,vectors[6].signature);

const args = new Map();
for(let i=2;i<process.argv.length;i+=2) args.set(process.argv[i],process.argv[i+1]);
if(args.has('--fixtures')) {
  writeFileSync(args.get('--fixtures'),JSON.stringify({vectors:vectors.map(
    ({label,wire,digest,signature,sender})=>({label,wire,digest,signature,sender}))},null,2)+'\n');
}
const command = args.has('--classpath')?['java','-cp',readFileSync(args.get('--classpath'),'utf8').trim(),
  'org.consenlabs.tokencore.wallet.transaction.Eip712InteropDriver']
  :args.has('--driver')?[args.get('--driver')]:null;
if (command) {
  const [bin,...cliArgs]=command;
  for (const v of vectors) {
    const result=spawnSync(bin,cliArgs,{input:v.wire,encoding:'utf8',timeout:20000});
    if(result.error||result.status!==0) throw new Error(String(result.error||result.stderr||result.status));
    const actual=JSON.parse(result.stdout);
    assert.equal(actual.digest,v.digest,v.label);
    assert.equal(actual.signature,v.signature,v.label);
    assert.equal(verifyTypedData(v.domain,v.types,v.message,actual.signature),v.sender,v.label);
    console.log(v.label,'digest/signature/recovery verified');
  }
}
