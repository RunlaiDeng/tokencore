import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {Wallet, decryptKeystoreJsonSync, encryptKeystoreJsonSync, toUtf8Bytes} from 'ethers';

const dir = new URL('../../src/test/resources/web3-v3/', import.meta.url);
const official = kdf => JSON.parse(readFileSync(new URL('official-'+kdf+'.json',dir),'utf8'));
const publicKey = '0x'+'46'.repeat(32);
const testWallet = new Wallet(publicKey);
const password = '测试🛰️-2026';
const sdkGenerated = JSON.parse(encryptKeystoreJsonSync({address:testWallet.address,privateKey:publicKey},
  toUtf8Bytes(password), {scrypt:{N:262144,r:8,p:1},iv:'0x'+'12'.repeat(16),
    salt:'0x'+'fc'.repeat(32),uuid:'0x'+'34'.repeat(16)}));
assert.equal(sdkGenerated.Crypto.kdf,'scrypt');

const args = new Map();
for(let i=2;i<process.argv.length;i+=2) args.set(process.argv[i],process.argv[i+1]);
const fixture = new URL('ethers-standard-scrypt.json', dir);
if (args.has('--write-fixture')) {
  writeFileSync(fixture,JSON.stringify(sdkGenerated,null,2)+'\n');
  process.exit(0);
}
assert.deepEqual(sdkGenerated,JSON.parse(readFileSync(fixture,'utf8')));
const cases = [
  {label:'published Ethereum PBKDF2',keystore:official('pbkdf2'),password:'testpassword'},
  {label:'published historical Ethereum scrypt',keystore:official('scrypt'),password:'testpassword',
    // Current Ethers enforces an RFC bound not used by this historical Ethereum fixture.
    // The original Ethereum test suite publishes the expected public fixture private key.
    source:new Wallet('0x7a28b5ba57c53603b0b07b56bba752f7784bf506fa95edc395f5cf6c7514fe9d')},
  {label:'modern Ethers scrypt using the Geth work factors and UTF-8',keystore:sdkGenerated,password},
];

const command=args.has('--classpath')?['java','-Xmx768m','-cp',readFileSync(args.get('--classpath'),'utf8').trim(),
  'org.consenlabs.tokencore.wallet.Web3V3InteropDriver']:args.has('--driver')?[args.get('--driver')]:null;
if (!command) throw new Error('Pass --classpath or --driver for the packed Tokencore SDK');
const [bin,...cliArgs]=command;
for(const fixture of cases){
  const expected=fixture.source ?? decryptKeystoreJsonSync(
    JSON.stringify(fixture.keystore),toUtf8Bytes(fixture.password));
  const input={keystore:fixture.keystore,password:fixture.password};
  const result=spawnSync(bin,cliArgs,{input:JSON.stringify(input),encoding:'utf8',timeout:90000});
  if(result.error||result.status!==0) throw new Error(String(result.error||result.stderr||result.status));
  const actual=JSON.parse(result.stdout);
  assert.equal('0x'+actual.address,expected.address.toLowerCase(),fixture.label);
  const exported=decryptKeystoreJsonSync(JSON.stringify(actual.exported),toUtf8Bytes(fixture.password));
  assert.equal(exported.address,expected.address,fixture.label);
  assert.equal(exported.privateKey,expected.privateKey,fixture.label);
  assert.equal(actual.exported.crypto.kdf,'pbkdf2');
  assert.throws(()=>decryptKeystoreJsonSync(JSON.stringify(actual.exported),toUtf8Bytes('not the password')));
  console.log(fixture.label, fixture.source ? 'Ethereum published key and Ethers export verified'
    : 'Ethers import and cross-SDK export verified');
}
