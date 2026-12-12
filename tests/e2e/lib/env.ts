import { APIRequestContext, APIResponse, request } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';
import { readState, State } from './harness';

export const SITE = 'mysite.test';

export function state(): State {
  return readState();
}

export const proxyUrl = (): string => `http://127.0.0.1:${state().proxyPort}`;
export const adminUrl = (): string => `http://127.0.0.1:${state().adminPort}`;
export const consoleUrl = (): string => `http://127.0.0.1:${state().uiPort}`;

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
