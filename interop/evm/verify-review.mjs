import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {getAddress, Interface, keccak256, MaxUint256, Transaction} from 'ethers';

export function verifyReview(classpath) {
  const from = getAddress('0x' + 'cd'.repeat(20));
  const to = getAddress('0x' + 'ab'.repeat(20));
  const other = getAddress('0x' + '12ef'.repeat(10));
  const huge = 2n ** 230n + 91n;
  const cap = 2n ** 160n - 1n;
  const cases = [];
  function check(data, expected, warning) {
    const tx = {type:2, chainId:'9007199254740993', nonce:cases.length, gasLimit:'130000', to,
      maxFeePerGas:'30000000001', maxPriorityFeePerGas:'1000000001', value:data === '0x' ? '91' : '0', data};
    const unsigned = Transaction.from(tx);
    cases.push({input:{...tx, from, expectedChainId:tx.chainId}, warning, expected:{...expected, from, to,
      dataHash:keccak256(data), selector:data.slice(0,10), signingHash:unsigned.unsignedHash,
      nonce:String(tx.nonce), chainId:tx.chainId, maxTotalWei:String(BigInt(tx.value)+BigInt(tx.gasLimit)*BigInt(tx.maxFeePerGas))}});
  }
  function abi(signature, args, expected, warning) {
    const iface = new Interface(['function ' + signature]);
    check(iface.encodeFunctionData(signature, args), expected, warning);
  }
  check('0x', {kind:'NATIVE_TRANSFER',recipient:to});
  check('0x12345678ff', {kind:'UNKNOWN'}, 'UNKNOWN_CALL');
  abi('transfer(address,uint256)', [other,huge], {kind:'TRANSFER',recipient:other,amount:String(huge)});
  abi('approve(address,uint256)', [other,MaxUint256], {kind:'APPROVE',spender:other,amountOrTokenId:String(MaxUint256)}, 'UNLIMITED_APPROVAL');
  abi('approve(address,address,uint160,uint48)', [from,other,cap,17],
    {kind:'PERMIT2_APPROVE',token:from,spender:other,amount:String(cap),expiration:'17'}, 'UNLIMITED_APPROVAL');
  abi('setApprovalForAll(address,bool)', [other,true], {kind:'SET_APPROVAL_FOR_ALL',spender:other,approved:'true'}, 'OPERATOR_APPROVAL');
  abi('transferFrom(address,address,uint256)', [from,other,huge], {kind:'TRANSFER_FROM',owner:from,recipient:other,amountOrTokenId:String(huge)}, 'AMBIGUOUS_ASSET');
  abi('permit(address,address,uint256,uint256,uint8,bytes32,bytes32)', [from,other,huge,123,27,'0x'+'11'.repeat(32),'0x'+'22'.repeat(32)],
    {kind:'PERMIT',owner:from,spender:other,amount:String(huge),deadline:'123'}, 'PERMIT_SIGNATURE');
  abi('safeTransferFrom(address,address,uint256)', [from,other,7], {kind:'SAFE_TRANSFER_721',owner:from,recipient:other,tokenId:'7'});
  for (const n of [0,1,31,32,33,64,257]) {
    const bytes = '0x'+'fc'.repeat(n);
    const common = {owner:from, recipient:other, tokenId:String(huge), extraDataBytes:String(n)};
    abi('safeTransferFrom(address,address,uint256,bytes)', [from,other,huge,bytes], {kind:'SAFE_TRANSFER_721',...common});
    abi('safeTransferFrom(address,address,uint256,uint256,bytes)', [from,other,huge,15,bytes], {kind:'SAFE_TRANSFER_1155',amount:'15',...common});
  }
  const run = spawnSync('java',['-cp',classpath,'org.consenlabs.tokencore.wallet.transaction.EvmReviewInteropDriver'],
    {input:JSON.stringify(cases.map(c => c.input)), encoding:'utf8',timeout:20000});
  assert.equal(run.status,0,String(run.error || run.stderr));
  const results = JSON.parse(run.stdout);
  assert.equal(results.length,cases.length);
  cases.forEach(({expected,warning},i) => {
    for (const [key,value] of Object.entries(expected)) assert.equal(results[i][key],value, 'case '+i+' '+key);
    if (warning) assert.ok(results[i].warnings.split(',').includes(warning),warning);
  });
  console.log(cases.length+' packaged reviews matched ethers ABI, calldata hash and type-2 signing hash');
}
