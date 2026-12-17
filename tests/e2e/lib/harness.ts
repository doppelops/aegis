// Starts the three real processes the tests drive, all on 127.0.0.1 with free ports, nothing external:
//   1. a tiny origin (HTML at /, a JSON-RPC answer at /mcp/search)
//   2. the real ./bin/aegis with a NON-default profile ("mysite"), two local feeds and an MCP route
//   3. the real ./bin/aegis-ui serving ui/dist in front of aegis's admin API
//   4. ./bin/aegis-e2e-panels (Aegis with one demo plugin panel) and a second aegis-ui in front of it
// State (ports, pids, temp dir) goes to .run/state.json for the tests; teardown kills the processes.
import { ChildProcess, spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
export const e2eDir = path.resolve(here, '..');
export const repoRoot = path.resolve(e2eDir, '..', '..');
export const stateFile = path.join(e2eDir, '.run', 'state.json');

export interface State {
  dir: string;
  originPort: number;
  proxyPort: number;
  adminPort: number;
  uiPort: number;
  /** The Aegis with a demo plugin panel, and the Console in front of it. */
  panelProxyPort: number;
  panelAdminPort: number;
  panelUiPort: number;
  pids: number[];
  /** Private key (PEM) of the one signing bot the proxy trusts, so tests can sign real Web Bot Auth requests. */
  botKeyPem: string;
}

export const BOT_AGENT = 'https://signed-bot.test';
export const BOT_KEY_ID = 'e2e-signed-bot';

export function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => {
      const { port } = s.address() as net.AddressInfo;
      s.close(() => resolve(port));
    });
  });
}

function startOrigin(port: number): Promise<http.Server> {
  const server = http.createServer((req, res) => {
    const xff = String(req.headers['x-forwarded-for'] ?? '');
    if (req.method === 'POST' && req.url?.startsWith('/mcp')) {
      req.resume();
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { tools: [{ name: 'search' }] } }));
      });
      return;
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html><title>origin</title><h1>origin ok</h1><p id="xff">${xff.replace(/[<>&]/g, '')}</p>`);
  });
  return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server)));
}

function aegisConfig(s: State): string {
  const upstream = `http://127.0.0.1:${s.originPort}`;
  const cfg = {
    version: 1,
    server: {
      mode: 'proxy',
      listen: `127.0.0.1:${s.proxyPort}`,
      admin_listen: `127.0.0.1:${s.adminPort}`,
      enforcement: 'enforce',
      admin: { writable: true, token_file: path.join(s.dir, 'admin.token') },
      proxy: {
        routes: [
          // The more specific route first; both use the non-default profile "mysite".
          { name: 'mysite-mcp', hosts: ['mysite.test'], paths: ['/mcp', '/mcp/*'], upstream, profile: 'mysite', protocol: 'mcp', display_name: 'mysite MCP' },
          { name: 'mysite-web', hosts: ['mysite.test'], paths: ['/*'], upstream, profile: 'mysite', display_name: 'mysite' },
        ],
      },
    },
    identity: { trusted_proxies: ['127.0.0.1/32', '::1/128'], client_ip_headers: [] },
    challenge: {
      default_kind: 'pow-argon2id',
      pow: { argon2_bits: 2, wasm_fallback: 'reject' },
      automation: { mode: 'observe' },
      interaction: { mode: 'observe' },
      self_test: true, // <path_prefix>/test, for trying the ladder's steps
      token: { signing_keys_file: path.join(s.dir, 'keys.json') },
    },
    events: { record_requests: true },
    feeds: [
      { name: 'test-dc', type: 'inline', kind: 'datacenter', cidrs: ['198.51.100.0/24'] },
      { name: 'test-goodbot', type: 'inline', kind: 'safelist', cidrs: ['203.0.113.0/24'] },
    ],
    web_bot_auth: {
      enabled: true,
      hosts: ['mysite.test'],
      // action "tag": a verified bot is labelled, not waved through, so policy rules still decide.
      directories: [{ name: 'test-signed-bot', agent: BOT_AGENT, path: path.join(s.dir, 'bot-jwks.json'), action: 'tag' }],
    },
    policies: { profiles: { mysite: { presets: ['public-discovery'], rules: [] } } },
  };
  return JSON.stringify(cfg, null, 2);
}

// The plugin Aegis: one site, writable admin API, the hold step on, request paths recorded.
function panelConfig(s: State, proxyPort: number): string {
  return JSON.stringify({
    version: 1,
    server: {
      mode: 'proxy',
      listen: `127.0.0.1:${proxyPort}`,
      admin_listen: `127.0.0.1:${s.panelAdminPort}`,
      enforcement: 'enforce',
      admin: { writable: true, token_file: path.join(s.dir, 'admin.token') },
      proxy: { routes: [{ name: 'panels', hosts: ['panels.test'], paths: ['/*'], upstream: `http://127.0.0.1:${s.originPort}` }] },
    },
    // Hold for flagged visitors, so the code step picker shows on Protection > Scoring & challenges.
    challenge: { interaction: { mode: 'step_up' }, token: { signing_keys_file: path.join(s.dir, 'keys.json') } },
    // Paths on events, so the Add-ons Watch → Enforce check can name the pages it would touch.
    events: { record_requests: true },
  });
}

async function waitFor(url: string, what: string, ms = 20000): Promise<void> {
  const end = Date.now() + ms;
  let last = '';
  while (Date.now() < end) {
    try {
      const r = await fetch(url);
      if (r.status < 500) return;
      last = `HTTP ${r.status}`;
    } catch (e) {
      last = String(e);
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`${what} did not come up at ${url}: ${last}`);
}

function launch(cmd: string, args: string[], env: NodeJS.ProcessEnv, log: string): ChildProcess {
  const out = fs.openSync(log, 'a');
  return spawn(cmd, args, { env: { ...process.env, ...env }, stdio: ['ignore', out, out], cwd: repoRoot });
}

export async function start(): Promise<void> {
  const aegis = path.join(repoRoot, 'bin', 'aegis');
  const ui = path.join(repoRoot, 'bin', 'aegis-ui');
  const panels = path.join(repoRoot, 'bin', 'aegis-e2e-panels');
  const dist = path.join(repoRoot, 'ui', 'dist');
  for (const f of [aegis, ui, panels, path.join(dist, 'index.html')]) {
    if (!fs.existsSync(f)) throw new Error(`${f} is missing: run "make test-e2e" (it builds aegis, aegis-ui and the console first)`);
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-e2e-'));
  const [originPort, proxyPort, adminPort, uiPort, panelProxyPort, panelAdminPort, panelUiPort] = await Promise.all(
    Array.from({ length: 7 }, () => freePort()),
  );
  const bot = crypto.generateKeyPairSync('ed25519');
  const s: State = { dir, originPort, proxyPort, adminPort, uiPort, panelProxyPort, panelAdminPort, panelUiPort, pids: [process.pid], botKeyPem: bot.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString() };
  const x = (bot.publicKey.export({ format: 'jwk' }) as { x: string }).x;
  fs.writeFileSync(path.join(dir, 'bot-jwks.json'), JSON.stringify({ keys: [{ kty: 'OKP', crv: 'Ed25519', x, use: 'sig', kid: BOT_KEY_ID }] }), { mode: 0o600 });
  const origin = await startOrigin(originPort);
  (globalThis as { __originServer?: http.Server }).__originServer = origin;

  const keys = spawnSync(aegis, ['keygen', '--out', path.join(dir, 'keys.json')], { encoding: 'utf8' });
  if (keys.status !== 0) throw new Error(`aegis keygen failed: ${keys.stderr}`);
  const tok = spawnSync(aegis, ['keygen', '--admin-token', '--out', path.join(dir, 'admin.token')], { encoding: 'utf8' });
  if (tok.status !== 0) throw new Error(`aegis keygen --admin-token failed: ${tok.stderr}`);
  const cfgPath = path.join(dir, 'aegis.yaml');
  fs.writeFileSync(cfgPath, aegisConfig(s), { mode: 0o600 });
  const check = spawnSync(aegis, ['validate', '--config', cfgPath], { encoding: 'utf8' });
  if (check.status !== 0) throw new Error(`the e2e config is invalid:\n${check.stdout}${check.stderr}`);

  const panelCfg = path.join(dir, 'panels.yaml');
  fs.writeFileSync(panelCfg, panelConfig(s, panelProxyPort), { mode: 0o600 });

  const a = launch(aegis, ['--config', cfgPath], {}, path.join(dir, 'aegis.log'));
  const u = launch(ui, ['--static-dir', dist], { AEGIS_UI_LISTEN: `127.0.0.1:${uiPort}`, AEGIS_TOKEN_FILE: path.join(dir, 'admin.token'), AEGIS_ADDR: `http://127.0.0.1:${adminPort}` }, path.join(dir, 'aegis-ui.log'));
  const pa = launch(panels, ['--config', panelCfg], {}, path.join(dir, 'aegis-panels.log'));
  const pu = launch(ui, ['--static-dir', dist], { AEGIS_UI_LISTEN: `127.0.0.1:${panelUiPort}`, AEGIS_TOKEN_FILE: path.join(dir, 'admin.token'), AEGIS_ADDR: `http://127.0.0.1:${panelAdminPort}` }, path.join(dir, 'aegis-ui-panels.log'));
  s.pids.push(a.pid!, u.pid!, pa.pid!, pu.pid!);
  fs.mkdirSync(path.dirname(stateFile), { recursive: true });
  fs.writeFileSync(stateFile, JSON.stringify(s));
  try {
    await waitFor(`http://127.0.0.1:${adminPort}/readyz`, 'aegis');
    await waitFor(`http://127.0.0.1:${uiPort}/`, 'aegis-ui');
    await waitFor(`http://127.0.0.1:${panelAdminPort}/readyz`, 'aegis-e2e-panels');
    await waitFor(`http://127.0.0.1:${panelUiPort}/`, 'aegis-ui (panels)');
  } catch (e) {
    const logs = ['aegis.log', 'aegis-ui.log', 'aegis-panels.log', 'aegis-ui-panels.log'].map((f) => `--- ${f} ---\n${tail(path.join(dir, f))}`);
    throw new Error(`${e}\n${logs.join('\n')}`);
  }
}

function tail(file: string): string {
  try {
    return fs.readFileSync(file, 'utf8').split('\n').slice(-30).join('\n');
  } catch {
    return '(no log)';
  }
}

export function readState(): State {
  return JSON.parse(fs.readFileSync(stateFile, 'utf8')) as State;
}

export function stop(): void {
  if (!fs.existsSync(stateFile)) return;
  const s = readState();
  for (const pid of s.pids) {
    if (pid === process.pid) continue;
    try {
      process.kill(pid, 'SIGTERM');
    } catch {
      /* already gone */
    }
  }
  fs.rmSync(stateFile, { force: true });
  if (process.env.E2E_KEEP_LOGS !== '1') fs.rmSync(s.dir, { recursive: true, force: true });
}
