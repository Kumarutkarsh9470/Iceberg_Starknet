// Solo-group helpers of device.mjs: the generated gas keys are stored only encrypted, and solo minters listen on
// loopback. Run: node --test e2e/device.test.mjs (no chain, no network).

// --- TUNABLE PARAMETERS ---
const PASSWORD = 'solo-test-password';
const KEYS = ['0x' + '11'.repeat(32), '0x' + '22'.repeat(32)];
/// Anvil's first default account: a public test key with a well-known address.
const ANVIL_KEY = '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
const ANVIL_ADDRESS = '0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266';
const PROXY = 'socks5h://127.0.0.1:9050';
const SEPOLIA_RPC = 'https://rpc.sepolia.example';

import { test } from 'node:test';
import { strict as assert } from 'node:assert';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:net';
import { SigningKey, Transaction, keccak256 } from '../member/node_modules/ethers/lib.esm/index.js';

process.env.DEVICE_MJS_IMPORT = '1';
const { sealKeys, openKeys, listenHost, decodePoolLog, addressOf, signTx, chainEnv, isLocalHost, reachableProxy, account, signFor, publicEnv, soloEnv } = await import('./device.mjs');

test('solo keys are sealed: no key in the file, the password opens them', () => {
  const sealed = sealKeys(KEYS, PASSWORD);
  const text = JSON.stringify(sealed);
  for (const k of KEYS) assert.ok(!text.includes(k.slice(2)));
  assert.deepEqual(openKeys(sealed, PASSWORD), KEYS);
});

test('a wrong password does not open the solo keys', () => {
  assert.throws(() => openKeys(sealKeys(KEYS, PASSWORD), 'wrong'), /wrong device password/);
});

test('solo minters listen on loopback, LAN minters on every interface', () => {
  assert.equal(listenHost('127.0.0.1:9601'), '127.0.0.1');
  assert.equal(listenHost('localhost:9602'), '127.0.0.1');
  assert.equal(listenHost('192.168.1.20:9601'), '0.0.0.0');
});

test('pool events are decoded as a public observer reads them; a sealed share is shown only in part', () => {
  const w = (n) => BigInt(n).toString(16).padStart(64, '0');
  const topics = { Deposit: '0xd0', Delivery: '0xde' };
  const sid = '0x' + 'ab'.repeat(32);
  const dep = decodePoolLog({ topics: ['0xD0', '0x' + w(7)], data: '0x' + w(3) + w(1_000_000), blockNumber: '0x10', transactionHash: '0x1' }, topics);
  assert.deepEqual([dep.event, dep.leafIndex, dep.amount, dep.block], ['Deposit', 3, '$1', 16]);
  const share = 'cd'.repeat(100);
  const del = decodePoolLog({ topics: ['0xde', sid], data: '0x' + w(1) + w(64) + w(100) + share, blockNumber: '0x11', transactionHash: '0x2' }, topics);
  assert.equal(del.shareIndex, 1);
  assert.match(del.sealedShare, /\(100 bytes, sealed/);
  assert.ok(!del.sealedShare.includes(share));
  assert.equal(decodePoolLog({ topics: ['0xff'], data: '0x' }, topics), null);
});

test('private keys never reach a command line: addresses and signatures are made in-process', () => {
  assert.equal(addressOf(ANVIL_KEY), ANVIL_ADDRESS);
  assert.equal(addressOf(ANVIL_KEY.slice(2)), ANVIL_ADDRESS);
  const { raw, hash } = signTx(ANVIL_KEY, { chainId: 11155111n, nonce: 3, gasPrice: 2n, gasLimit: 21_000n, to: ANVIL_ADDRESS, value: 5n });
  const tx = Transaction.from(raw);
  assert.equal(tx.from, ANVIL_ADDRESS);
  assert.equal(tx.hash, hash);
  assert.deepEqual([tx.chainId, tx.nonce, tx.value], [11155111n, 3, 5n]);
  assert.ok(!raw.includes(ANVIL_KEY.slice(2)));
  const source = readFileSync(new URL('./device.mjs', import.meta.url), 'utf8');
  assert.ok(!source.includes("'--private-key'"), 'device.mjs passes --private-key to a child process');
});

test('cast and forge reach a remote RPC through Tor, one circuit per account and one for public reads', () => {
  assert.deepEqual(chainEnv(SEPOLIA_RPC, 'public', null, 'run1'), {}, 'no proxy running: direct, as before');
  const relay = chainEnv(SEPOLIA_RPC, 'acct-0xaa', PROXY, 'run1');
  const gas = chainEnv(SEPOLIA_RPC, 'acct-0xbb', PROXY, 'run1');
  const pub = chainEnv(SEPOLIA_RPC, 'public', PROXY, 'run1');
  const next = chainEnv(SEPOLIA_RPC, 'acct-0xaa', PROXY, 'run2');
  for (const e of [relay, gas, pub, next]) {
    const url = new URL(e.ALL_PROXY);
    assert.equal(url.protocol, 'socks5h:', 'the RPC host is resolved by Tor, not locally');
    assert.equal(`${url.hostname}:${url.port}`, '127.0.0.1:9050');
    assert.equal(e.HTTPS_PROXY, e.ALL_PROXY);
    assert.equal(e.HTTP_PROXY, e.ALL_PROXY);
  }
  const auth = (e) => { const u = new URL(e.ALL_PROXY); return `${u.username}:${u.password}`; };
  assert.equal(new Set([relay, gas, pub, next].map(auth)).size, 4, 'Tor isolates by SOCKS username/password');
  assert.equal(auth(relay), auth(chainEnv(SEPOLIA_RPC, 'acct-0xaa', PROXY, 'run1')), 'one account keeps its circuit in a run');
});

test('a loopback or LAN RPC is called direct (Tor cannot reach it)', () => {
  for (const url of ['http://127.0.0.1:8545', 'http://localhost:8545', 'http://[::1]:8545', 'http://192.168.1.20:8545', 'http://10.0.0.5:8545', 'http://172.20.0.2:8545']) {
    assert.deepEqual(chainEnv(url, 'public', PROXY, 'run1'), {}, url);
  }
  assert.ok(!isLocalHost('172.32.0.1') && !isLocalHost('rpc.sepolia.example') && !isLocalHost('8.8.8.8'));
});

test('the Tor proxy is used only when something answers on its port', async () => {
  const server = createServer((socket) => socket.destroy());
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  const up = `socks5h://127.0.0.1:${server.address().port}`;
  assert.equal(await reachableProxy(up), up);
  await new Promise((done) => server.close(done));
  assert.equal(await reachableProxy(up), null);
  assert.equal(await reachableProxy(null), null);
});

test('every cast or forge call that names an RPC carries the circuit environment', () => {
  const source = readFileSync(new URL('./device.mjs', import.meta.url), 'utf8');
  const calls = source.split(/\r?\n/).filter((line) => /run(Once)?\('(cast|forge)'/.test(line));
  const networked = calls.filter((line) => !/'(calldata|keccak)'/.test(line));
  assert.ok(networked.length >= 10, `found ${networked.length} calls`);
  for (const line of networked) {
    if (/run\('forge'/.test(line)) continue;                     // its env block is checked below
    assert.match(line, /extraEnv/, line.trim());
  }
  assert.match(source, /extraEnv: \{\s*\.\.\.deployEnv,/, 'the pool deploy (forge) goes through the deployer circuit');
});

test('without a raw key, the account is the engine\'s: its address, and the engine signs', () => {
  const env = { SIGNER_URL: 'http://127.0.0.1:1', SIGNER_TOKEN: 't', GAS_ADDRESS: ANVIL_ADDRESS.toLowerCase() };
  const gas = account('gas', env);
  assert.deepEqual(gas, { name: 'gas', key: null, address: ANVIL_ADDRESS });
  assert.equal(account('gas', { ...env, GAS_KEY: KEYS[0] }).key, KEYS[0], 'a raw key, when set, is used instead');
  assert.throws(() => account('relay', env), /RELAY_KEY is not set/);
  assert.throws(() => account('gas', { GAS_ADDRESS: ANVIL_ADDRESS }), /GAS_KEY is not set/, 'no ticket: no engine account');
  // The engine is sent the unsigned transaction and answers with a signature; the result must recover to the account.
  const sent = [];
  const engine = (name, unsigned) => {
    sent.push([name, unsigned]);
    const sig = new SigningKey(ANVIL_KEY).sign(keccak256(unsigned));
    return { r: sig.r, s: sig.s, y_parity: sig.yParity };
  };
  const fields = { chainId: 31337n, nonce: 1, gasPrice: 2n, gasLimit: 21_000n, to: ANVIL_ADDRESS, value: 5n };
  const remote = signFor(gas, fields, engine);
  assert.deepEqual(remote, signTx(ANVIL_KEY, fields));
  assert.equal(sent[0][0], 'gas');
  assert.equal(sent[0][1], Transaction.from({ type: 0, ...fields, data: '0x' }).unsignedSerialized);
  const other = { name: 'gas', key: null, address: '0x' + '11'.repeat(20) };
  assert.throws(() => signFor(other, fields, engine), /the engine signed as/);
});

test('cast, forge, the dealer and Tor get no secret from the environment', () => {
  const env = publicEnv({ PATH: 'p', GAS_KEY: 'k', RELAY_KEY: 'r', SIGNER_TOKEN: 't', DEVICE_PASSWORD: 'd', SIGNER_URL: 'u', GAS_ADDRESS: 'a' });
  assert.deepEqual(env, { PATH: 'p', SIGNER_URL: 'u', GAS_ADDRESS: 'a' });
});

test('solo devices 1 and 2 sign with their own key, without device 0\'s ticket or relay', () => {
  const env = { PATH: 'p', DEVICE_PASSWORD: 'd', SIGNER_URL: 'u', SIGNER_TOKEN: 't', GAS_ADDRESS: 'a', RELAY_ADDRESS: 'r' };
  const keys = [{ key: null }, { key: KEYS[0] }, { key: KEYS[1] }];
  assert.deepEqual(soloEnv(keys, 0, env), env);
  assert.deepEqual(soloEnv(keys, 2, env), { PATH: 'p', DEVICE_PASSWORD: 'd', GAS_KEY: KEYS[1] });
});
