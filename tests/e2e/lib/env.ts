import { APIRequestContext, APIResponse, request } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { BOT_AGENT, BOT_KEY_ID, readState, State } from './harness';

export const SITE = 'mysite.test';

export function state(): State {
  return readState();
}

export const proxyUrl = (): string => `http://127.0.0.1:${state().proxyPort}`;
export const adminUrl = (): string => `http://127.0.0.1:${state().adminPort}`;
export const consoleUrl = (): string => `http://127.0.0.1:${state().uiPort}`;
/** The proxy of the Aegis that has a demo plugin panel (site panels.test). */
export const panelProxyUrl = (): string => `http://127.0.0.1:${state().panelProxyPort}`;
/** The Console in front of the Aegis that has a demo plugin panel. */
export const panelConsoleUrl = (): string => `http://127.0.0.1:${state().panelUiPort}`;

/** A visitor of mysite.test arriving from `ip` (Aegis trusts 127.0.0.1, so X-Forwarded-For sets the address). */
export class Visitor {
  private constructor(
    private readonly ctx: APIRequestContext,
    readonly ip: string,
  ) {}

  static async from(ip: string, userAgent = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36'): Promise<Visitor> {
    const ctx = await request.newContext({
      baseURL: proxyUrl(),
      extraHTTPHeaders: { host: SITE, 'x-forwarded-for': ip, 'user-agent': userAgent },
      maxRedirects: 0,
    });
    return new Visitor(ctx, ip);
  }

  get(path: string, headers: Record<string, string> = {}): Promise<APIResponse> {
    return this.ctx.get(path, { headers });
  }

  postJSON(path: string, body: unknown): Promise<APIResponse> {
    return this.ctx.post(path, { data: body, headers: { accept: 'application/json' } });
  }

  /** One-off request from `ip` (no context to clean up). */
  static async visit(ip: string, path: string, headers: Record<string, string> = {}): Promise<{ status: number; type: string; body: string }> {
    const v = await Visitor.from(ip);
    try {
      const r = await v.get(path, headers);
      return { status: r.status(), type: r.headers()['content-type'] ?? '', body: await r.text() };
    } finally {
      await v.dispose();
    }
  }

  dispose(): Promise<void> {
    return this.ctx.dispose();
  }
}

/** Admin API read (the console's own backend does the same). */
export async function adminJSON<T>(p: string): Promise<T> {
  const token = fs.readFileSync(path.join(state().dir, 'admin.token'), 'utf8').trim();
  const r = await fetch(`${adminUrl()}${p}`, { headers: { authorization: `Bearer ${token}` } });
  if (!r.ok) throw new Error(`GET ${p}: HTTP ${r.status}`);
  return (await r.json()) as T;
}

/** Admin API read from the Aegis that has a demo plugin panel. */
export async function panelAdminJSON<T>(p: string): Promise<T> {
  const token = fs.readFileSync(path.join(state().dir, 'admin.token'), 'utf8').trim();
  const r = await fetch(`http://127.0.0.1:${state().panelAdminPort}${p}`, { headers: { authorization: `Bearer ${token}` } });
  if (!r.ok) throw new Error(`GET ${p}: HTTP ${r.status}`);
  return (await r.json()) as T;
}

/** Admin API write to the Aegis that has a demo plugin panel. */
export async function panelAdminPUT(p: string, body: unknown): Promise<void> {
  const token = fs.readFileSync(path.join(state().dir, 'admin.token'), 'utf8').trim();
  const r = await fetch(`http://127.0.0.1:${state().panelAdminPort}${p}`, {
    method: 'PUT',
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!r.ok) throw new Error(`PUT ${p}: HTTP ${r.status} ${await r.text()}`);
}

/**
 * Web Bot Auth (RFC 9421) headers for a request to mysite.test. By default signed by the bot the proxy
 * trusts and made now; `key: 'forged'` signs with a key nobody trusts, `agent` names another signing
 * directory, `age` moves the signature into the past (seconds).
 */
export function signedBot(opts: { key?: 'trusted' | 'forged'; agent?: string; age?: number } = {}): Record<string, string> {
  const agent = opts.agent ?? BOT_AGENT;
  const now = Math.floor(Date.now() / 1000) - (opts.age ?? 0);
  const params = `("@authority" "signature-agent");created=${now - 5};expires=${now + 120};keyid="${BOT_KEY_ID}";tag="web-bot-auth"`;
  const base = `"@authority": ${SITE}\n"signature-agent": "${agent}"\n"@signature-params": ${params}`;
  const pem = opts.key === 'forged' ? crypto.generateKeyPairSync('ed25519').privateKey : crypto.createPrivateKey(state().botKeyPem);
  const sig = crypto.sign(null, Buffer.from(base), pem).toString('base64');
  return { 'signature-input': `sig1=${params}`, signature: `sig1=:${sig}:`, 'signature-agent': `"${agent}"` };
}
