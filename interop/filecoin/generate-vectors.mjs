import fs from 'node:fs';
import assert from 'node:assert/strict';
import {blake2b} from '@noble/hashes/blake2.js';
import {base32} from 'iso-base/rfc4648';
import {Message} from 'iso-filecoin/message';
import * as Wallet from 'iso-filecoin/wallet';
import {AddressDelegated, AddressBLS, fromString, isIdMaskAddress} from 'iso-filecoin/address';

// Public scalar-2 and scalar-3 test keys, fictitious transfer intents, no RPC.
const senderSeed = Uint8Array.from([...Array(31).fill(0),2]);
const recipientSeed = Uint8Array.from([...Array(31).fill(0),3]);
const evmHex = '0x6813Eb9362372EEF6200f3b1dbC3f819671cBA69';
const hex = b=>Buffer.from(b).toString('hex');
const reserved = [
  '0xff0000000000000000000000000000000000002a',
  '0x0000000000000000000000000000000000000000',
  '0x0000000000000000000000000000000000000001',
  '0xfe00000000000000000000000000000000000003'
];
assert.ok(isIdMaskAddress(reserved[0]));

function fixture(network, kind) {
  const sender = Wallet.accountFromPrivateKey(senderSeed,'SECP256K1',network);
  const bls = Wallet.accountFromPrivateKey(recipientSeed,'BLS',network);
  let recipient,method;
  if(kind==='bls') {
    recipient=AddressBLS.fromPublicKey(bls.publicKey,network);
    method=0;
  } else {
    recipient=AddressDelegated.fromEthAddress(evmHex,network);
    method=3844450837;
    assert.equal(recipient.toEthAddress(),evmHex);
  }
  const msg={
    version:0,nonce:7,gasLimit:54321,gasFeeCap:'65537',gasPremium:'128',
    value:'10000000000000000000',from:sender.address.toString(),to:recipient.toString(),
    method,params:''
  };
  // No payload is present: Lotus CLI for native->0x value uses InvokeEVM
  // and only CBOR-wraps a parameter if one was supplied. See cli/send.go.
  assert.equal(fromString(msg.to).toString(),recipient.toString());
  const message=new Message(msg);
  const signature=Wallet.signMessage(senderSeed,'SECP256K1',msg);
  assert.ok(Wallet.verify(signature,message.cidBytes(),sender.publicKey));
  const data={
    from:msg.from,to:msg.to,recipientBytes:hex(recipient.toBytes()),method,
    unsigned:hex(message.serialize()),
    cid:'b'+base32.encode(message.cidBytes(),false).toLowerCase(),
    digest:hex(blake2b(message.cidBytes(),{dkLen:32})),rsv:signature.toLotus().Data
  };
  if(kind==='evm')data.ethAddress=recipient.toEthAddress();
  return Object.entries(data).map(([k,v])=>network+'.'+kind+'.'+k+'='+v).join('\n');
}

const data=['mainnet','testnet'].flatMap(net=>['bls','evm'].map(kind=>fixture(net,kind)));
const negative=reserved.map((address,index)=>'reserved.'+index+'='+new AddressDelegated(10,Buffer.from(address.slice(2),'hex'),'mainnet').toString());
negative.push('short='+new AddressDelegated(10,Buffer.alloc(19,1),'mainnet').toString());
const out='# Independently generated iso-filecoin 7.4.8 deterministic vectors.\n'+[...data,...negative].join('\n')+'\n';
if(process.argv[2])fs.writeFileSync(process.argv[2],out);else process.stdout.write(out);
