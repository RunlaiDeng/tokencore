import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {Interface} from 'ethers';

const [flag, path] = process.argv.slice(2);
if (flag !== '--classpath' || !path) throw new Error('Pass --classpath from writeEvmInteropClasspath');
const classpath = readFileSync(path, 'utf8').trim();
const iface = new Interface(['function transfer(address to,uint256 amount)']);
const address = '0x00000000000000000000000000000000000000ab';
for (const amount of [0n, 42n, (1n << 63n) - 1n, 10n ** 19n, (1n << 256n) - 1n]) {
  const actual = spawnSync('java', ['-cp', classpath,
    'org.consenlabs.tokencore.wallet.transaction.TronAmountTest', amount.toString()], {
    encoding: 'utf8', timeout: 30000,
  });
  if (actual.error || actual.status !== 0) throw new Error(String(actual.error || actual.stderr || actual.status));
  assert.equal('0x' + actual.stdout.trim(), iface.encodeFunctionData('transfer', [address, amount]));
  console.log('TRC-20 serialized transfer matches Ethers ABI at amount', amount.toString());
}
