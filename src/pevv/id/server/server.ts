/** The listener: TLS with a hybrid post-quantum group, the account UI's static files, and the request pipeline. */
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import { extname, join, resolve } from 'node:path';
import { ready } from '@serenity-kit/opaque';
import type { App } from './app';
import { handle, SECURITY_HEADERS, secure, type RawRequest, type Route } from './http';
import { isLoopbackHost } from './config';
import { accountRoutes } from './routes/account';
import { adminRoutes } from './routes/admin';
import { authRoutes } from './routes/auth';
import { factorRoutes } from './routes/factors';
import { oauthRoutes } from './routes/oauth';
import { orgRoutes } from './routes/orgs';

export const routes: Route[] = [...authRoutes, ...factorRoutes, ...accountRoutes, ...orgRoutes, ...adminRoutes, ...oauthRoutes];

/** The hybrid group alone by default: a client that cannot do it is refused rather than served classically. */
export const PQ_GROUPS = 'X25519MLKEM768';
export const CLASSICAL_GROUPS = 'X25519MLKEM768:X25519:prime256v1';

const MAX_BODY = 64 * 1024;

const TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.wasm': 'application/wasm', '.json': 'application/json', '.woff2': 'font/woff2',
};

/** `wasm-unsafe-eval` is for the OPAQUE WebAssembly only; no inline or remote script. */
const CSP = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/** Pages of the single-page account UI: each is served its `account.html`. */
const PAGES = new Set(['/', '/register', '/login', '/verify', '/reset', '/recover', '/trust', '/device', '/account', '/admin', '/orgs', '/oauth/authorize']);

export function clientIp(app: App, req: http.IncomingMessage): string {
  const peer = (req.socket.remoteAddress ?? '').replace(/^::ffff:/, '');
  if (app.config.behindProxy && app.config.trustedProxy && peer === app.config.trustedProxy) {
    // The last entry is the one our own proxy added; earlier ones are whatever the client claimed.
    const last = String(req.headers['x-forwarded-for'] ?? '').split(',').pop()?.trim();
    if (last) return last;
  }
  return peer;
}

/**
 * The files the UI may serve, keyed by URL path: `account.html` and every regular file under `assets/`, listed once at
 * start-up. A request is only ever looked up in this map, so no file path is built from the URL.
 */
export function uiFiles(uiDir: string): Map<string, string> {
  const root = resolve(uiDir);
  const files = new Map<string, string>([['/account.html', join(root, 'account.html')]]);
  const walk = (dir: string, prefix: string): void => {
    let entries: fs.Dirent[];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (e.isDirectory()) walk(join(dir, e.name), `${prefix}/${e.name}`);
      else if (e.isFile()) files.set(`${prefix}/${e.name}`, join(dir, e.name));
    }
  };
  walk(join(root, 'assets'), '/assets');
  return files;
}

function serveStatic(app: App, files: Map<string, string>, path: string, res: http.ServerResponse): boolean {
  const page = PAGES.has(path);
  const file = files.get(page ? '/account.html' : path);
  if (!file) return false;
  let data: Buffer;
  try { data = fs.readFileSync(file); } catch { return false; }
  res.writeHead(200, {
    ...SECURITY_HEADERS,
    'content-type': TYPES[extname(file)] ?? 'application/octet-stream',
    'content-security-policy': CSP,
    'permissions-policy': 'publickey-credentials-get=(self), publickey-credentials-create=(self), camera=(), microphone=(), geolocation=()',
    'cache-control': page ? 'no-store' : 'public, max-age=31536000, immutable',
    ...(secure(app) ? { 'strict-transport-security': 'max-age=31536000' } : {}),
  });
  res.end(data);
  return true;
}

export function requestListener(app: App, uiDir: string | null) {
  const files = uiDir ? uiFiles(uiDir) : null;
  return (req: http.IncomingMessage, res: http.ServerResponse): void => {
    const url = req.url ?? '/';
    const path = url.split('?')[0]!;
    // `/oauth/authorize` is a page; the authorisation itself is an API call that page makes.
    if (req.method === 'GET' && files && serveStatic(app, files, path, res)) return;
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) {
        res.writeHead(413, { 'content-type': 'application/json', connection: 'close' });
        res.end(JSON.stringify({ error: 'too-large', message: 'the request is too large' }));
        req.destroy();
      } else chunks.push(c);
    });
    req.on('end', () => {
      if (size > MAX_BODY) return;
      const headers: Record<string, string | undefined> = {};
      for (const [k, v] of Object.entries(req.headers)) headers[k] = Array.isArray(v) ? v.join(', ') : v;
      const raw: RawRequest = { method: req.method ?? 'GET', url, headers, ip: clientIp(app, req), body: Buffer.concat(chunks).toString('utf8') };
      handle(app, routes, raw).then((r) => {
        res.writeHead(r.status, { ...r.headers, ...(r.cookies.length ? { 'set-cookie': r.cookies } : {}) });
        res.end(r.body);
      }).catch(() => { res.writeHead(500); res.end(); });
    });
  };
}

export interface Running { server: http.Server; url: string; close(): Promise<void> }

/** Start listening. Plain HTTP only on this machine, or behind a proxy that does TLS. */
export async function listen(app: App, o: { uiDir?: string | null; listen?: string } = {}): Promise<Running> {
  await ready;
  const spec = o.listen ?? app.config.listen;
  const m = /^(\[[^\]]+\]|[^:]+):(\d{1,5})$/.exec(spec);
  if (!m) throw new Error('listen must be host:port');
  const host = m[1]!.replace(/^\[|\]$/g, ''), port = Number(m[2]);
  const { tlsCert, tlsKey, behindProxy, allowClassicalTls } = app.config;
  const listener = requestListener(app, o.uiDir ?? null);
  let server: http.Server;
  if (tlsCert && tlsKey) {
    server = https.createServer({
      cert: fs.readFileSync(tlsCert), key: fs.readFileSync(tlsKey),
      minVersion: 'TLSv1.3',
      ecdhCurve: allowClassicalTls ? CLASSICAL_GROUPS : PQ_GROUPS,
    }, listener);
  } else {
    if (!behindProxy && !isLoopbackHost(host)) throw new Error('refusing plain HTTP beyond this machine: give --tls-cert and --tls-key, or --behind-proxy');
    server = http.createServer(listener);
  }
  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;
  server.maxHeadersCount = 64;
  await new Promise<void>((ok, fail) => { server.once('error', fail); server.listen(port, host, ok); });
  const at = server.address() as { port: number };
  const timer = setInterval(() => { try { app.prune(); void app.mail?.drain(); } catch { /* next time */ } }, 60_000);
  timer.unref();
  return {
    server,
    url: `${tlsCert ? 'https' : 'http'}://${m[1]}:${at.port}`,
    close: () => new Promise((ok) => { clearInterval(timer); server.close(() => ok()); server.closeAllConnections(); }),
  };
}
