import fs from 'node:fs';
import assert from 'node:assert/strict';
import {Action, Transaction, PrivateKey, KeyType, Bytes, Signature} from '@wharfkit/antelope';
const read=p=>JSON.parse(fs.readFileSync(p,'utf8'));
const fields=(...fields)=>fields.map(v=>({name:v[0],type:v[1]}));
const structs=[
  {name:'transfer',base:'',fields:fields(['from','name'],['to','name'],['quantity','asset'],['memo','string'])},
  {name:'permission_level',base:'',fields:fields(['actor','name'],['permission','name'])},
  {name:'key_weight',base:'',fields:fields(['key','public_key'],['weight','uint16'])},
  {name:'permission_level_weight',base:'',fields:fields(['permission','permission_level'],['weight','uint16'])},
  {name:'wait_weight',base:'',fields:fields(['wait_sec','uint32'],['weight','uint16'])},
  {name:'authority',base:'',fields:fields(['threshold','uint32'],['keys','key_weight[]'],['accounts','permission_level_weight[]'],['waits','wait_weight[]'])},
  {name:'newaccount',base:'',fields:fields(['creator','name'],['name','name'],['owner','authority'],['active','authority'])},
  {name:'buyrambytes',base:'',fields:fields(['payer','name'],['receiver','name'],['bytes','uint32'])},
];
const abi={version:'eosio::abi/1.1',types:[],structs,actions:['transfer','newaccount','buyrambytes'].map(name=>({name,type:name,ricardian_contract:''})),tables:[],ricardian_clauses:[],error_messages:[],abi_extensions:[]};
const cases=read(process.argv[2]), old=read(process.argv[3]), expected={};
let high=0, changed=0;
for(const f of cases){
  const signer=new PrivateKey(KeyType.K1,Bytes.from(f.secret)), auth=[{actor:f.creator,permission:'active'}];
  const action=(account,name,data)=>Action.from({account,name,authorization:auth,data},abi);
  let actions;
  if(f.type==='transfer'){
    actions=[action(f.contract,'transfer',{from:f.creator,to:f.receiver,quantity:f.quantity,memo:f.memo})];
  } else {
    const authority={threshold:1,keys:[{key:f.newKey,weight:1}],accounts:[],waits:[]};
    actions=[action('eosio','newaccount',{creator:f.creator,name:f.newAccount,owner:authority,active:authority}),action('eosio','buyrambytes',{payer:f.creator,receiver:f.newAccount,bytes:f.buyRam})];
  }
  const expiration=new Date((Math.floor(f.headMillis/1000)+f.expirySeconds)*1000).toISOString().slice(0,19);
  const common={expiration,ref_block_num:f.lastBlock&65535,ref_block_prefix:f.refPrefix,max_net_usage_words:0,max_cpu_usage_ms:0,delay_sec:0,context_free_actions:[],actions,transaction_extensions:[]};
  if(f.lastBlock>65535){
     assert.throws(()=>Transaction.from({...common,ref_block_num:f.lastBlock}),'SDK rejects full block number');
     high++;
  }
  const tx=Transaction.from(common);
  const digest=tx.signingDigest(f.chainId), signingData=tx.signingData(f.chainId);
  const normalized=JSON.parse(JSON.stringify(tx));
  normalized.net_usage_words=normalized.max_net_usage_words;
  delete normalized.max_net_usage_words;
  // JSON uses numbers in the original EOS4J DTO.
  for(const key of ['ref_block_num','ref_block_prefix','net_usage_words','max_cpu_usage_ms','delay_sec'])normalized[key]=Number(normalized[key]);
  const previous=old[f.id];
  assert.equal(previous.status,'ok');
  const oldTx=structuredClone(previous.request.transaction);
  assert.equal(oldTx.ref_block_num,f.lastBlock);
  oldTx.ref_block_num=common.ref_block_num;
  assert.deepEqual(oldTx,normalized);
  const priorSig=Signature.from(previous.request.signatures[0]);
  assert(priorSig.recoverDigest(digest).equals(signer.toPublic()),f.id+' old SDK recovery');
  assert(priorSig.verifyDigest(digest,signer.toPublic()),f.id+' old SDK verification');
  const sig=signer.signDigest(digest);
  assert(sig.recoverDigest(digest).equals(signer.toPublic()));
  assert(sig.verifyDigest(digest,signer.toPublic()));
  if(String(sig)!==String(priorSig))changed++;
  expected[f.id]={request:{compression:previous.request.compression,transaction:normalized,signatures:[String(sig)]},digest:String(digest),signingData:signingData.hexString,oldSignature:String(priorSig)};
}
fs.writeFileSync(process.argv[4],JSON.stringify(expected,null,2)+'\n');
console.log({cases:Object.keys(expected).length,oldSDKSignaturesVerified:Object.keys(expected).length,oldSDKFieldsMatched:Object.keys(expected).length,fullTaposRejected:high,deterministicSignatureChanges:changed});
