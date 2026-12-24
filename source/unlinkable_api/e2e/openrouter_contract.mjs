// Runs the OpenRouter contract (member/test/openrouter.contract.ts) against the local simulator or openrouter.ai.
//
//   node e2e/openrouter_contract.mjs                 simulator: builds and starts mock-openrouter --upstream in front
//                                                    of local Ollama (default http://127.0.0.1:11434, its own API, qwen3.5:4b)
//   node e2e/openrouter_contract.mjs --live --model <id>
//                                                    openrouter.ai with the group's management key (OPENROUTER_MGMT_KEY,
//                                                    else the first line of source/keys/openrouter.key, the file
//                                                    sim_devices.mjs --live reads; git-ignored).
//                                                    Creates one key (limit 0.05 USD, 10 minutes), sends one synthetic
//                                                    prompt with it, deletes it. A `:free` model id costs nothing.
// Options:
//   --upstream <url>          simulator upstream: Ollama's root (its own API), or any OpenAI-compatible API, e.g.
//                             https://api.groq.com/openai/v1 with its key in MOCK_UPSTREAM_KEY
//   --upstream-model <name>   upstream model the simulator maps --model to (default qwen3.5:4b)
//   --upstream-extra <json>   merged into each upstream request (Ollama default: no thinking, the planner's num_ctx,
//                             temperature 0)
//   --model <id>              OpenRouter model id the contract chats with (default openai/gpt-4o-mini)
//   --no-strict               plain chat instead of the planner's strict json_schema request
//   --no-build                use the mock-openrouter binary already built
// The simulator's management key is random and discarded; its certificate goes to a temp folder.

// --- TUNABLE PARAMETERS ---
const SIM_PORT = 8463;
const DEFAULT_UPSTREAM = 'http://127.0.0.1:11434';
/// The contract's schema has no nullable fields, which 4b follows in strict mode; the planner's schema needs 9b
/// (e2e/sim_devices.mjs, docs/OPENROUTER_SIMULATOR.md).
const DEFAULT_UPSTREAM_MODEL = 'qwen3.5:4b';
/// no thinking, the planner's context (llm/client.py PLANNER_NUM_CTX), temperature 0 for repeatable runs
const DEFAULT_OLLAMA_EXTRA = '{"think":false,"options":{"num_ctx":16384,"temperature":0}}';
const DEFAULT_MODEL = 'openai/gpt-4o-mini';
const LIVE_HOST = 'openrouter.ai';
const START_TIMEOUT_MS = 20_000;

import { spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import https from 'node:https';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const TARGET_DIR = process.env.CARGO_TARGET_DIR || join(ROOT, 'target');
const EXE = process.platform === 'win32' ? '.exe' : '';

const { values } = parseArgs({
  options: {
    live: { type: 'boolean', default: false },
    upstream: { type: 'string', default: DEFAULT_UPSTREAM },
    'upstream-model': { type: 'string', default: DEFAULT_UPSTREAM_MODEL },
    'upstream-extra': { type: 'string' },
    model: { type: 'string', default: DEFAULT_MODEL },
    'no-strict': { type: 'boolean', default: false },
    'no-build': { type: 'boolean', default: false },
  },
});

function contract(env) {
  const test = join(ROOT, 'member', 'test', 'openrouter.contract.ts');
  const run = spawnSync(process.execPath, ['--experimental-strip-types', '--no-warnings', '--test', test], {
    cwd: join(ROOT, 'member'),
    stdio: 'inherit',
    env: { ...process.env, ...env, OR_MODEL: values.model, OR_STRICT: values['no-strict'] ? '0' : '1' },
  });
  return run.status ?? 1;
}

function liveKey() {
  if (process.env.OPENROUTER_MGMT_KEY) return process.env.OPENROUTER_MGMT_KEY.trim();
  const file = join(ROOT, '..', 'keys', 'openrouter.key');   // source/keys/, git-ignored (as sim_devices.mjs)
  if (existsSync(file)) return readFileSync(file, 'utf8').split(/\r?\n/)[0].trim();
  throw new Error('--live needs OPENROUTER_MGMT_KEY or source/keys/openrouter.key');
}

function probe(ca) {
  return new Promise((resolve) => {
    const request = https.request(
      { hostname: 'localhost', port: SIM_PORT, path: '/api/v1/key', method: 'GET', ca, timeout: 2_000 },
      (response) => { response.resume(); resolve(response.statusCode === 401); },
    );
    request.on('error', () => resolve(false));
    request.on('timeout', () => { request.destroy(); resolve(false); });
    request.end();
  });
}

async function simulator() {
  if (!values['no-build']) {
    const build = spawnSync('cargo', ['build', '--quiet', '-p', 'mock-openrouter'], { cwd: ROOT, stdio: 'inherit' });
    if (build.status !== 0) throw new Error('cargo build -p mock-openrouter failed');
  }
  const dir = mkdtempSync(join(tmpdir(), 'or-contract-'));
  const cert = join(dir, 'sim-cert.pem');
  const management = `sk-or-v1-${randomBytes(32).toString('hex')}`;
  const isOllama = /:11434\/?$/.test(values.upstream);
  const extra = values['upstream-extra'] ?? (isOllama ? DEFAULT_OLLAMA_EXTRA : null);
  const args = [
    '--listen', `127.0.0.1:${SIM_PORT}`, '--cert-out', cert, '--cert-name', 'localhost',
    '--upstream', values.upstream, '--upstream-kind', isOllama ? 'ollama' : 'openai', '--model', `${values.model}=${values['upstream-model']}`,
    ...(extra ? ['--upstream-extra', extra] : []),
  ];
  const child = spawn(join(TARGET_DIR, 'debug', 'mock-openrouter' + EXE), args, {
    stdio: ['ignore', 'inherit', 'inherit'],
    env: { ...process.env, MOCK_MANAGEMENT_KEY: management },
  });
  const stop = () => { child.kill(); rmSync(dir, { recursive: true, force: true }); };
  const deadline = Date.now() + START_TIMEOUT_MS;
  while (!(existsSync(cert) && (await probe(readFileSync(cert, 'utf8'))))) {
    if (child.exitCode !== null || Date.now() > deadline) { stop(); throw new Error('the simulator did not start'); }
    await new Promise((r) => setTimeout(r, 250));
  }
  return { env: { OR_HOST: `localhost:${SIM_PORT}`, OR_MGMT_KEY: management, OR_EXTRA_CA: cert, OR_USAGE_WAIT_S: '5' }, stop };
}

let status;
if (values.live) {
  console.log(`contract against ${LIVE_HOST}, model ${values.model}`);
  status = contract({ OR_HOST: LIVE_HOST, OR_MGMT_KEY: liveKey(), OR_EXTRA_CA: '' });
} else {
  const sim = await simulator();
  console.log(`contract against the simulator: ${values.model} -> ${values['upstream-model']} at ${values.upstream}`);
  try {
    status = contract(sim.env);
  } finally {
    sim.stop();
  }
}
process.exit(status);
