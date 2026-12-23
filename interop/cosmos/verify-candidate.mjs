import fs from 'node:fs';
import assert from 'node:assert/strict';
import {makeSignDoc,makeSignBytes} from '@cosmjs/proto-signing';
import {toHex,fromBase64,toUtf8} from '@cosmjs/encoding';
import {Secp256k1,Secp256k1Signature,sha256} from '@cosmjs/crypto';
import {TxBody,TxRaw,AuthInfo} from 'cosmjs-types/cosmos/tx/v1beta1/tx';
import {PubKey} from 'cosmjs-types/cosmos/crypto/secp256k1/keys';
import {MsgExecuteContract} from 'cosmjs-types/cosmwasm/wasm/v1/tx';

const expected=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
const actual=JSON.parse(fs.readFileSync(process.argv[3],'utf8'));
assert.equal(Object.keys(actual).length,expected.vectors.length);
for(const v of expected.vectors){
 const c=v.case,item=actual[c.label];
 assert.equal(item.raw,v.raw);
 assert.equal(item.txHash,v.txHash);
 const serialized=fromBase64(item.raw);
 assert.equal(toHex(sha256(serialized)).toUpperCase(),item.txHash);
 const tx=TxRaw.decode(serialized),body=TxBody.decode(tx.bodyBytes),auth=AuthInfo.decode(tx.authInfoBytes);
 assert.equal(tx.signatures.length,1);
 assert.equal(body.messages.length,1);
 assert.equal(body.messages[0].typeUrl,'/cosmwasm.wasm.v1.MsgExecuteContract');
 const msg=MsgExecuteContract.decode(body.messages[0].value);
 assert.equal(msg.sender,v.sender);assert.equal(msg.contract,v.contract);
 assert.equal(msg.funds.length,0); // no payment of additional bank coins
 const json=JSON.parse(Buffer.from(msg.msg).toString('utf8'));
 assert.deepEqual(json,{transfer:{recipient:v.recipient,amount:c.amount}});
 assert.equal(body.memo,c.memo);assert.equal(body.timeoutHeight,BigInt(c.timeout));
 assert.equal(auth.signerInfos.length,1);assert.equal(auth.signerInfos[0].sequence,BigInt(c.sequence));
 assert.equal(auth.signerInfos[0].modeInfo.single.mode,1);
 assert.equal(auth.signerInfos[0].publicKey.typeUrl,'/cosmos.crypto.secp256k1.PubKey');
 const pbkey=PubKey.decode(auth.signerInfos[0].publicKey.value).key;
 assert.equal(toHex(pbkey),v.publicKey);
 assert.equal(auth.fee.gasLimit,BigInt(c.gas));assert.equal(auth.fee.payer,'');assert.equal(auth.fee.granter,'');
 assert.deepEqual(auth.fee.amount,BigInt(c.fee)>0n?[{denom:c.feeDenom,amount:c.fee}]:[]);
 const sig=Secp256k1Signature.fromFixedLength(tx.signatures[0]);
 const isValid=(bytes,chain)=>Secp256k1.verifySignature(sig,
   sha256(makeSignBytes(makeSignDoc(bytes,tx.authInfoBytes,chain,BigInt(c.account)))),pbkey);
 assert.ok(isValid(tx.bodyBytes,c.chainId));
 assert.equal(isValid(tx.bodyBytes,c.chainId+'-wrong'),false);
 // Alter a single independently encoded intent field: all recipient/contract/units are bound.
 const changed=MsgExecuteContract.encode({...msg,msg:toUtf8(JSON.stringify({transfer:{recipient:v.recipient,amount:'2'}}))}).finish();
 const wrongBody=TxBody.encode({...body,messages:[{...body.messages[0],value:changed}]}).finish();
 assert.equal(isValid(wrongBody,c.chainId),false);
 const wrongContract=MsgExecuteContract.encode({...msg,contract:v.recipient}).finish();
 const wrongTarget=TxBody.encode({...body,messages:[{...body.messages[0],value:wrongContract}]}).finish();
 assert.equal(isValid(wrongTarget,c.chainId),false);
 console.log(c.label+': actual JAR canonical CW20 message, fee/chain/uint bounds and signing match SDK; changed fields invalidate signature');
}
