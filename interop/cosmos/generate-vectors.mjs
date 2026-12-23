import fs from 'node:fs';
import assert from 'node:assert/strict';
import {bech32} from '@scure/base';
import {DirectSecp256k1Wallet, Registry, makeAuthInfoBytes, makeSignDoc, makeSignBytes} from '@cosmjs/proto-signing';
import {toBech32,fromBech32,fromBase64,toBase64,toHex,toUtf8} from '@cosmjs/encoding';
import {Secp256k1, Secp256k1Signature, sha256} from '@cosmjs/crypto';
import {MsgExecuteContract} from 'cosmjs-types/cosmwasm/wasm/v1/tx';
import {TxBody, TxRaw, AuthInfo} from 'cosmjs-types/cosmos/tx/v1beta1/tx';
import {PubKey} from 'cosmjs-types/cosmos/crypto/secp256k1/keys';

const key = Uint8Array.from([...Array(31).fill(0),2]);
const recipientKey = Uint8Array.from([...Array(31).fill(0),3]);
const typeUrl='/cosmwasm.wasm.v1.MsgExecuteContract';

// Public deterministic keys and fabricated contract identifiers, no RPC.
// UInt128/uint64 boundary values are signing vectors, not account balance claims.
const cases=[
 {label:'modern',prefix:'wasm',chainId:'cosmwasm-offline-1',contractSize:32,contractByte:0x54,
  amount:(2n**128n-1n).toString(),fee:'650',feeDenom:'uwasm',account:'18446744073709551615',sequence:'9007199254740993',
  gas:'120000',timeout:'18446744073709551615',memo:'离线向量'},
 {label:'legacy',prefix:'juno',chainId:'juno-offline-1',contractSize:20,contractByte:0x31,
  amount:'1',fee:'0',feeDenom:'ujuno',account:'0',sequence:'0',gas:'200000',timeout:'0',memo:''},
 {label:'fee',prefix:'osmos',chainId:'osmos-offline-9',contractSize:32,contractByte:0xd3,
  amount:'123456789',fee:'10000000001',feeDenom:'uosmo',account:'7',sequence:'8',gas:'345678',timeout:'17',memo:'CW20 transfer'}
];
const registry=new Registry([[typeUrl,MsgExecuteContract]]);
const vectors=[];
for(const c of cases){
 const senderWallet=await DirectSecp256k1Wallet.fromKey(key,c.prefix);
 const recipientWallet=await DirectSecp256k1Wallet.fromKey(recipientKey,c.prefix);
 const [source]=await senderWallet.getAccounts(),[dest]=await recipientWallet.getAccounts();
 const contract=toBech32(c.prefix,new Uint8Array(c.contractSize).fill(c.contractByte));
 assert.equal(fromBech32(contract,90).data.length,c.contractSize);
 const payload={transfer:{recipient:dest.address,amount:c.amount}};
 const json=JSON.stringify(payload);
 const msg={sender:source.address,contract,msg:toUtf8(json),funds:[]};
 const any=registry.encodeAsAny({typeUrl,value:msg});
 const body=TxBody.encode(TxBody.fromPartial({messages:[any],memo:c.memo,timeoutHeight:BigInt(c.timeout)})).finish();
 const pubkey={typeUrl:'/cosmos.crypto.secp256k1.PubKey',value:PubKey.encode({key:source.pubkey}).finish()};
 const fees=BigInt(c.fee)>0n?[{denom:c.feeDenom,amount:c.fee}]:[];
 const auth=makeAuthInfoBytes([{pubkey,sequence:BigInt(c.sequence)}],fees,Number(c.gas),undefined,undefined);
 const signDoc=makeSignDoc(body,auth,c.chainId,BigInt(c.account));
 const response=await senderWallet.signDirect(source.address,signDoc);
 const signature=fromBase64(response.signature.signature);
 assert.ok(Secp256k1.verifySignature(Secp256k1Signature.fromFixedLength(signature),sha256(makeSignBytes(signDoc)),source.pubkey));
 const raw=TxRaw.encode({bodyBytes:response.signed.bodyBytes,authInfoBytes:response.signed.authInfoBytes,signatures:[signature]}).finish();
 const decoded=MsgExecuteContract.decode(TxBody.decode(TxRaw.decode(raw).bodyBytes).messages[0].value);
 assert.equal(decoded.contract,contract);
 assert.equal(decoded.funds.length,0);
 assert.equal(Buffer.from(decoded.msg).toString('utf8'),json);
 const authDecoded=AuthInfo.decode(auth);
 assert.equal(authDecoded.signerInfos[0].sequence,BigInt(c.sequence));
 vectors.push({case:c,sender:source.address,recipient:dest.address,contract,json,contractPayloadHex:toHex(fromBech32(contract,90).data),
   messageHex:toHex(any.value),publicKey:toHex(source.pubkey),raw:toBase64(raw),txHash:toHex(sha256(raw)).toUpperCase()});
}
const invalidWords=bech32.toWords(new Uint8Array(32).fill(0x54));
invalidWords[invalidWords.length-1]|=1;
const nonzeroPadding=bech32.encode('wasm',invalidWords);
assert.throws(()=>fromBech32(nonzeroPadding,90));
const out=JSON.stringify({source:'CosmJS 0.39.0 + cosmjs-types 0.11.0',vectors,nonzeroPadding},null,2)+'\n';
if(process.argv[2])fs.writeFileSync(process.argv[2],out);else process.stdout.write(out);
