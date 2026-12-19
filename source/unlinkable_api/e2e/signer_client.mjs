// Asks the iceberg engine's signer (iceberg_engine/cloud_signer.py) for one signature, so device.mjs can sign
// synchronously like its cast calls. stdin: {"account": "gas" | "relay", "tx": "0x<unsigned transaction>"};
// stdout: the signer's answer {r, s, y_parity, hash, from}. SIGNER_URL and SIGNER_TOKEN come from the environment.
// On a refusal, the signer's reason goes to stderr and the exit code is 1.

// --- TUNABLE PARAMETERS ---
const TIMEOUT_MS = 20_000;

import { request } from 'node:http';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

/// POST /sign over loopback HTTP (node:http: no proxy, no Origin header).
export function engineSign(url, token, body, timeoutMs = TIMEOUT_MS) {
  const target = new URL('/sign', url);
  if (target.protocol !== 'http:' || target.hostname !== '127.0.0.1') {
    return Promise.reject(new Error('SIGNER_URL must be http://127.0.0.1:<port>'));
  }
  const data = Buffer.from(JSON.stringify(body));
  return new Promise((resolve, reject) => {
    const req = request(target, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': data.length, Authorization: `Bearer ${token}` },
      timeout: timeoutMs,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        let parsed = {};
        try {
          parsed = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
        } catch {
          // keep {}: the status says what happened
        }
        if (res.statusCode === 200) return resolve(parsed);
        const why = parsed.error ?? `HTTP ${res.statusCode}`;
        reject(new Error(res.statusCode === 401 ? `the engine's signer ticket ended (${why})` : `the engine refused to sign: ${why}`));
      });
    });
    req.on('timeout', () => req.destroy(new Error('the engine did not answer in time')));
    req.on('error', reject);
    req.end(data);
  });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    const { SIGNER_URL, SIGNER_TOKEN } = process.env;
    if (!SIGNER_URL || !SIGNER_TOKEN) throw new Error('SIGNER_URL and SIGNER_TOKEN are not set');
    const out = await engineSign(SIGNER_URL, SIGNER_TOKEN, JSON.parse(readFileSync(0, 'utf8')));
    process.stdout.write(JSON.stringify(out));
  } catch (error) {
    process.stderr.write(`${error.message}\n`);
    process.exitCode = 1;
  }
}
