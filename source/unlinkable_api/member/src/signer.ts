// The member's two spending accounts (depositor and relay): a raw key from the environment, or the iceberg engine's
// signer (iceberg_engine/cloud_signer.py), which keeps the key and signs each transaction after checking it.
// The engine signs transactions only; messages and typed data are refused here before any request.

// --- TUNABLE PARAMETERS ---
const SIGN_TIMEOUT_MS = 20_000;

import { request } from 'node:http';
import {
  AbstractSigner,
  Signature,
  Transaction,
  Wallet,
  copyRequest,
  getAddress,
  resolveAddress,
  resolveProperties,
} from 'ethers';
import type { Provider, TransactionRequest, TypedDataDomain, TypedDataField } from 'ethers';

/// The engine's answer: the signature over the unsigned transaction it was sent.
export interface EngineSignature {
  r: string;
  s: string;
  y_parity: number;
  from: string;
}

/// POST /sign to the engine over loopback HTTP (node:http: no proxy, no Origin header).
export function engineSign(url: string, token: string, account: string, unsigned: string): Promise<EngineSignature> {
  const target = new URL('/sign', url);
  if (target.protocol !== 'http:' || target.hostname !== '127.0.0.1') {
    return Promise.reject(new Error('SIGNER_URL must be http://127.0.0.1:<port>'));
  }
  const data = Buffer.from(JSON.stringify({ account, tx: unsigned }));
  return new Promise((resolve, reject) => {
    const req = request(
      target,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Content-Length': data.length, Authorization: `Bearer ${token}` },
        timeout: SIGN_TIMEOUT_MS,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => {
          let parsed: { error?: string } & Partial<EngineSignature> = {};
          try {
            parsed = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}');
          } catch {
            // the status says what happened
          }
          if (res.statusCode === 200) return resolve(parsed as EngineSignature);
          const why = parsed.error ?? `HTTP ${res.statusCode}`;
          reject(new Error(res.statusCode === 401 ? `the engine's signer ticket ended (${why})` : `the engine refused to sign: ${why}`));
        });
      },
    );
    req.on('timeout', () => req.destroy(new Error('the engine did not answer in time')));
    req.on('error', reject);
    req.end(data);
  });
}

/// An ethers signer whose key stays in the iceberg engine.
export class EngineSigner extends AbstractSigner {
  readonly account: string;
  readonly address: string;
  readonly url: string;
  readonly token: string;

  constructor(account: string, address: string, url: string, token: string, provider: Provider | null = null) {
    super(provider);
    this.account = account;
    this.address = getAddress(address);
    this.url = url;
    this.token = token;
  }

  async getAddress(): Promise<string> {
    return this.address;
  }

  connect(provider: Provider | null): EngineSigner {
    return new EngineSigner(this.account, this.address, this.url, this.token, provider);
  }

  /// As ethers' Wallet does, but the signature comes from the engine; it must recover to this account.
  async signTransaction(tx: TransactionRequest): Promise<string> {
    const req = copyRequest(tx);
    const { to, from } = await resolveProperties({
      to: req.to ? resolveAddress(req.to, this) : undefined,
      from: req.from ? resolveAddress(req.from, this) : undefined,
    });
    if (to != null) req.to = to;
    if (from != null && getAddress(from) !== this.address) throw new Error('transaction from does not match the signer');
    delete req.from;
    const btx = Transaction.from(req as Parameters<typeof Transaction.from>[0]);
    const sig = await engineSign(this.url, this.token, this.account, btx.unsignedSerialized);
    btx.signature = Signature.from({ r: sig.r, s: sig.s, yParity: sig.y_parity === 1 ? 1 : 0 });
    if (btx.from !== this.address) throw new Error(`the engine signed as ${btx.from}, not ${this.address}`);
    return btx.serialized;
  }

  async signMessage(_message: string | Uint8Array): Promise<string> {
    throw new Error('the engine signs transactions only');
  }

  async signTypedData(
    _domain: TypedDataDomain,
    _types: Record<string, TypedDataField[]>,
    _value: Record<string, unknown>,
  ): Promise<string> {
    throw new Error('the engine signs transactions only');
  }
}

/// The signer for one account: `keyVar` holds its raw key, else `addressVar` its address and the engine signs
/// (SIGNER_URL, SIGNER_TOKEN). `account` is the engine's name for it (gas, relay).
export function accountSigner(
  keyVar: string,
  addressVar: string,
  account: string,
  env: NodeJS.ProcessEnv = process.env,
): AbstractSigner {
  const key = env[keyVar]?.trim();
  if (key) return new Wallet(key);
  const address = env[addressVar]?.trim();
  if (address && env.SIGNER_URL && env.SIGNER_TOKEN) return new EngineSigner(account, address, env.SIGNER_URL, env.SIGNER_TOKEN);
  throw new Error(`environment variable ${keyVar} is not set`);
}
