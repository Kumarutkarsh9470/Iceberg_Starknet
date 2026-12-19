// EngineSigner: the key stays in the iceberg engine; this stand-in engine signs what it is sent with a known key,
// and the signed transaction must equal the one a local Wallet produces.

import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test } from 'node:test';
import { SigningKey, Transaction, Wallet, keccak256 } from 'ethers';
import { EngineSigner, accountSigner } from '../src/signer.ts';

const KEY = '0x' + '42'.repeat(32);
const TOKEN = 't'.repeat(43);
const TX = {
  chainId: 31337n,
  nonce: 5,
  maxPriorityFeePerGas: 1_000_000_000n,
  maxFeePerGas: 3_000_000_000n,
  gasLimit: 90_000n,
  to: '0x' + 'ab'.repeat(20),
  value: 0n,
  data: '0x1234',
  type: 2,
};

async function fakeEngine(refuse = false) {
  const seen: { account: string; tx: string; auth?: string; origin?: string }[] = [];
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const { account, tx } = JSON.parse(body);
      seen.push({ account, tx, auth: req.headers.authorization, origin: req.headers.origin });
      if (refuse) {
        res.writeHead(403, { 'Content-Type': 'application/json' }).end(JSON.stringify({ error: 'chain 1 is not one this app uses' }));
        return;
      }
      const sig = new SigningKey(KEY).sign(keccak256(tx));
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ r: sig.r, s: sig.s, y_parity: sig.yParity, from: new Wallet(KEY).address }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return { url, seen, close: () => server.close() };
}

test('the engine signs the transaction a local wallet would', async () => {
  const engine = await fakeEngine();
  try {
    const address = new Wallet(KEY).address;
    const signer = new EngineSigner('relay', address, engine.url, TOKEN);
    const signed = await signer.signTransaction(TX);
    assert.equal(signed, await new Wallet(KEY).signTransaction(TX));
    assert.equal(Transaction.from(signed).from, address);
    assert.deepEqual(engine.seen.map((s) => [s.account, s.auth, s.origin]), [['relay', `Bearer ${TOKEN}`, undefined]]);
    assert.equal(engine.seen[0].tx, Transaction.from(TX).unsignedSerialized);   // the unsigned form, no signature
  } finally {
    engine.close();
  }
});

test('a signature from another key is not accepted', async () => {
  const engine = await fakeEngine();
  try {
    const signer = new EngineSigner('gas', '0x' + '11'.repeat(20), engine.url, TOKEN);
    await assert.rejects(signer.signTransaction(TX), /the engine signed as/);
  } finally {
    engine.close();
  }
});

test("the engine's refusal and messages are errors", async () => {
  const engine = await fakeEngine(true);
  try {
    const signer = new EngineSigner('gas', new Wallet(KEY).address, engine.url, TOKEN);
    await assert.rejects(signer.signTransaction(TX), /the engine refused to sign: chain 1/);
    await assert.rejects(signer.signMessage('hi'), /transactions only/);
    assert.equal(engine.seen.length, 1);
  } finally {
    engine.close();
  }
});

test('the signer comes from the raw key, else from the engine, else is missing', async () => {
  assert.ok(accountSigner('K', 'A', 'gas', { K: KEY }) instanceof Wallet);
  const remote = accountSigner('K', 'A', 'gas', { A: new Wallet(KEY).address, SIGNER_URL: 'http://127.0.0.1:1', SIGNER_TOKEN: TOKEN });
  assert.ok(remote instanceof EngineSigner);
  assert.throws(() => accountSigner('K', 'A', 'gas', { A: new Wallet(KEY).address }), /K is not set/);
  assert.throws(() => new EngineSigner('gas', 'not an address', 'http://127.0.0.1:1', TOKEN));
  await assert.rejects(new EngineSigner('gas', new Wallet(KEY).address, 'http://example.com', TOKEN).signTransaction(TX), /127\.0\.0\.1/);
});
