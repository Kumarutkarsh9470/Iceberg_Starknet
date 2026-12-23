// OpenRouter contract: what the member client, the minters and the Iceberg cloud planner rely on, checked against a
// server. The same file runs unchanged against the local simulator (mock-openrouter --upstream) and against the
// real openrouter.ai, so a simulator that drifts from the real service shows up as a live failure here, not in
// production. Runner: e2e/openrouter_contract.mjs (it starts the simulator, or points at openrouter.ai with --live).
//
// Environment (the test is skipped without OR_HOST):
//   OR_HOST          `name` or `name:port` (openrouter.ai, or localhost:<port> for the simulator)
//   OR_MGMT_KEY      management (provisioning) key; creates one short-lived key with a small limit, deletes it after
//   OR_EXTRA_CA      PEM of the simulator's certificate (not for openrouter.ai)
//   OR_MODEL         model id for the chat checks (default openai/gpt-4o-mini; a `:free` id costs nothing live)
//   OR_STRICT        1 (default): the chat sends the planner's request shape (strict json_schema,
//                    provider.require_parameters); 0: a plain chat, for a model without structured outputs
//   OR_USAGE_WAIT_S  how long the reported usage may take to appear on the key (default 90)
//
// The chat goes through ask() of src/ask.ts, the code the member CLI and the Iceberg app use. The key-management
// calls are plain HTTPS here; the minters make the same calls over joint TLS (2PC), so the TLS profile check below
// is what tells whether minting would still work against this server.

// --- TUNABLE PARAMETERS ---
/// TLS the minters' joint TLS speaks (docs/M0_VERIFICATION.md V1, spec section 7.2): TLS 1.2, ECDHE on P-256,
/// AES-128-GCM-SHA256, ALPN http/1.1. Node cannot report extended master secret (also required); it is not checked.
const MINTER_CIPHERS = ['ECDHE-ECDSA-AES128-GCM-SHA256', 'ECDHE-RSA-AES128-GCM-SHA256'];
const KEY_LIMIT_USD = 0.05;
const KEY_LIFETIME_S = 600;
const LIST_PAGES_MAX = 50;
const USAGE_POLL_MS = 5_000;
const REQUEST_TIMEOUT_MS = 30_000;

import { after, test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import https from 'node:https';
import tls, { rootCertificates } from 'node:tls';

import { ask } from '../src/ask.ts';

const HOST = process.env.OR_HOST ?? '';
const MGMT = process.env.OR_MGMT_KEY ?? '';
const EXTRA_CA = process.env.OR_EXTRA_CA || null;
const MODEL = process.env.OR_MODEL || 'openai/gpt-4o-mini';
const STRICT = (process.env.OR_STRICT ?? '1') !== '0';
const USAGE_WAIT_S = Number(process.env.OR_USAGE_WAIT_S ?? 90);
const skip = HOST ? false : 'OR_HOST not set (run e2e/openrouter_contract.mjs)';

const [hostname, portText] = HOST.split(':');
const port = portText ? Number(portText) : 443;
const ca = EXTRA_CA ? [...rootCertificates, readFileSync(EXTRA_CA, 'utf8')] : undefined;

interface Reply {
  status: number;
  body: any;
}

function call(method: string, path: string, bearer: string | null, body?: object): Promise<Reply> {
  const payload = body === undefined ? undefined : JSON.stringify(body);
  return new Promise((resolve, reject) => {
    const request = https.request(
      {
        hostname, port, path, method, ca, timeout: REQUEST_TIMEOUT_MS,
        headers: {
          ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
          ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) } : {}),
          'Accept-Encoding': 'identity',
        },
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on('data', (c: Buffer) => chunks.push(c));
        response.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed: unknown = null;
          try { parsed = JSON.parse(text); } catch { /* the status is still checked */ }
          resolve({ status: response.statusCode ?? 0, body: parsed });
        });
        response.on('error', reject);
      },
    );
    request.on('timeout', () => request.destroy(new Error(`${method} ${path}: timed out`)));
    request.on('error', reject);
    request.end(payload);
  });
}

/// The fields the minters parse from a key's metadata (minter/crates/openrouter-http/src/keys.rs).
function assertKeyShape(key: any, where: string): void {
  assert.equal(typeof key?.hash, 'string', `${where}: hash`);
  assert.ok(key.hash.length > 0, `${where}: hash is empty`);
  assert.equal(typeof key.name, 'string', `${where}: name`);
  assert.ok(key.limit === null || typeof key.limit === 'number', `${where}: limit is a number or null`);
  assert.equal(typeof key.usage, 'number', `${where}: usage`);
  assert.ok(key.expires_at === null || !Number.isNaN(Date.parse(key.expires_at)), `${where}: expires_at`);
}

const state: { name: string; hash: string | null; key: string | null; cost: number | null } = {
  name: `0x${randomBytes(8).toString('hex')}`,
  hash: null,
  key: null,
  cost: null,
};

// Properties deliberately not in alphabetical order: a strict reply writes its fields in schema order, and the
// planner relies on it (a plan's `kind` before its steps, a step's `fn` before its `args`). A proxy that re-sorts
// the schema's keys changes what the model writes; the chat test checks the reply's key order.
const SCHEMA_ORDER = ['kind', 'word', 'number'];
const SCHEMA = {
  type: 'object',
  properties: { kind: { type: 'string', enum: ['answer'] }, word: { type: 'string' }, number: { type: 'integer' } },
  required: SCHEMA_ORDER,
  additionalProperties: false,
};

after(async () => {
  if (state.hash && MGMT) await call('DELETE', `/api/v1/keys/${state.hash}`, MGMT).catch(() => undefined);
});

test('TLS: the server accepts the minters\' profile (TLS 1.2, ECDHE P-256, AES-128-GCM, http/1.1)', { skip }, async () => {
  const socket = tls.connect({
    host: hostname, port, servername: hostname, ca,
    minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2', ciphers: MINTER_CIPHERS.join(':'), ecdhCurve: 'P-256',
    ALPNProtocols: ['http/1.1'],
  });
  await new Promise<void>((resolve, reject) => { socket.once('secureConnect', resolve); socket.once('error', reject); });
  try {
    assert.equal(socket.getProtocol(), 'TLSv1.2');
    const cipher = socket.getCipher().name;   // OpenSSL name, e.g. ECDHE-ECDSA-AES128-GCM-SHA256
    assert.ok(MINTER_CIPHERS.includes(cipher), `cipher ${cipher}`);
    assert.equal(socket.alpnProtocol, 'http/1.1');
  } finally {
    socket.destroy();
  }
});

test('an unknown API key is refused with 401 and an error message', { skip }, async () => {
  const reply = await call('GET', '/api/v1/key', 'sk-or-v1-' + '0'.repeat(64));
  assert.equal(reply.status, 401);
  assert.equal(typeof reply.body?.error?.message, 'string');
});

test('X1: the management key creates a key with a limit and an expiry (201, plaintext key at top level)', { skip: skip || (!MGMT && 'OR_MGMT_KEY not set') }, async () => {
  const expires = new Date(Date.now() + KEY_LIFETIME_S * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  const reply = await call('POST', '/api/v1/keys', MGMT, { name: state.name, limit: KEY_LIMIT_USD, expires_at: expires });
  assert.equal(reply.status, 201, JSON.stringify(reply.body?.error ?? null));
  assert.equal(typeof reply.body?.key, 'string');
  assert.ok(reply.body.key.startsWith('sk-or-'), 'key prefix sk-or-');
  assertKeyShape(reply.body.data, 'create');
  assert.equal(reply.body.data.name, state.name);
  assert.equal(reply.body.data.limit, KEY_LIMIT_USD);
  assert.equal(reply.body.data.key, undefined, 'the plaintext key is not inside data (DEVIATIONS.md D1)');
  state.hash = reply.body.data.hash;
  state.key = reply.body.key;
});

test('X2: the key list with include_expired=true holds the new key', { skip: skip || (!MGMT && 'OR_MGMT_KEY not set') }, async () => {
  assert.ok(state.hash, 'needs X1');
  let found: any = null;
  for (let page = 0; page < LIST_PAGES_MAX && !found; page++) {
    const reply = await call('GET', `/api/v1/keys?include_expired=true&offset=${page * 100}`, MGMT);
    assert.equal(reply.status, 200);
    assert.ok(Array.isArray(reply.body?.data), 'data is an array');
    if (reply.body.data.length === 0) break;
    reply.body.data.forEach((key: any, i: number) => assertKeyShape(key, `list[${i}]`));
    found = reply.body.data.find((key: any) => key.hash === state.hash);
  }
  assert.ok(found, 'the new key is listed');
  assert.equal(found.name, state.name);
});

test('X3: one key\'s metadata by hash', { skip: skip || (!MGMT && 'OR_MGMT_KEY not set') }, async () => {
  assert.ok(state.hash, 'needs X1');
  const reply = await call('GET', `/api/v1/keys/${state.hash}`, MGMT);
  assert.equal(reply.status, 200);
  assertKeyShape(reply.body?.data, 'get');
  assert.equal(reply.body.data.hash, state.hash);
});

test('the minted key describes itself (GET /api/v1/key: limit, usage, no hash)', { skip: skip || (!MGMT && 'OR_MGMT_KEY not set') }, async () => {
  assert.ok(state.key, 'needs X1');
  const reply = await call('GET', '/api/v1/key', state.key);
  assert.equal(reply.status, 200);
  const data = reply.body?.data;
  assert.equal(data?.limit, KEY_LIMIT_USD);
  assert.equal(typeof data.usage, 'number');
  assert.ok(data.limit_remaining === null || typeof data.limit_remaining === 'number');
  assert.equal(data.hash, undefined);
});

test(`chat: the planner's request shape gets a reply that follows the schema (${MODEL}, strict ${STRICT})`, { skip: skip || (!MGMT && 'OR_MGMT_KEY not set') }, async () => {
  assert.ok(state.key, 'needs X1');
  const reply = await ask({
    host: HOST, apiKey: state.key, model: MODEL, agent: null, extraRootCa: EXTRA_CA,
    system: 'Reply with a JSON object only: kind "answer", the number 7 and the word "hi".',
    prompt: 'Give the number 7 and the word hi.',
    ...(STRICT ? { schema: SCHEMA } : {}),
  });
  const parsed = JSON.parse(reply.text.trim().replace(/^```(?:json)?\s*|\s*```$/g, ''));
  assert.equal(parsed.kind, 'answer');
  assert.equal(parsed.number, 7);
  assert.equal(typeof parsed.word, 'string');
  if (STRICT) assert.deepEqual(Object.keys(parsed), SCHEMA_ORDER, 'the reply keeps the schema\'s field order');
  assert.equal(typeof reply.costUsd, 'number', 'usage.cost is reported (the member records it)');
  assert.ok(reply.costUsd! >= 0);
  state.cost = reply.costUsd;
});

test('chat: an unknown model id is refused with an error, not answered', { skip: skip || (!MGMT && 'OR_MGMT_KEY not set') }, async () => {
  assert.ok(state.key, 'needs X1');
  await assert.rejects(
    ask({ host: HOST, apiKey: state.key, model: 'iceberg-contract/no-such-model', agent: null, extraRootCa: EXTRA_CA, prompt: 'hi' }),
    /chat: HTTP status 4\d\d/,
  );
});

test('chat: an unknown key is refused with 401', { skip }, async () => {
  await assert.rejects(
    ask({ host: HOST, apiKey: 'sk-or-v1-' + '0'.repeat(64), model: MODEL, agent: null, extraRootCa: EXTRA_CA, prompt: 'hi' }),
    /chat: HTTP status 401/,
  );
});

test('settle: the chat\'s cost appears in the key\'s usage', { skip: skip || (!MGMT && 'OR_MGMT_KEY not set') }, async () => {
  assert.ok(state.hash && state.cost !== null, 'needs X1 and the chat');
  const deadline = Date.now() + USAGE_WAIT_S * 1000;
  for (;;) {
    const reply = await call('GET', `/api/v1/keys/${state.hash}`, MGMT);
    assert.equal(reply.status, 200);
    // OpenRouter may round the usage it reports; within a millionth of a dollar is the same amount.
    if (reply.body.data.usage + 1e-6 >= state.cost!) return;
    if (Date.now() > deadline) assert.fail(`usage ${reply.body.data.usage} after ${USAGE_WAIT_S}s, chat cost ${state.cost}`);
    await new Promise((r) => setTimeout(r, USAGE_POLL_MS));
  }
});

test('delete: the key is removed ({"deleted": true})', { skip: skip || (!MGMT && 'OR_MGMT_KEY not set') }, async () => {
  assert.ok(state.hash, 'needs X1');
  const reply = await call('DELETE', `/api/v1/keys/${state.hash}`, MGMT);
  assert.equal(reply.status, 200);
  assert.equal(reply.body?.deleted, true);
  state.hash = null;
});
