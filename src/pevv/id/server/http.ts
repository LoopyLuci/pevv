/**
 * The request pipeline as a pure function (request in, reply out), and the one place where authentication, step-up, the
 * administrator check, the Origin rule and the protocol version are enforced. Routes only declare what they need.
 */
import { PROTOCOL } from '../shared/protocol';
import type { Account, App } from './app';
import { ApiError, bad, forbidden, unauthorized } from './errors';
import { findSession, steppedUp, SESSION_TTL, type Session } from './sessions';

/**
 * `public`: no session. `session`: any session, also one waiting for its second factor. `full`: signed in. `stepup`: signed
 * in and proved it again in the last 5 minutes. `admin` / `admin-stepup`: the same for an administrator.
 */
export type Auth = 'public' | 'session' | 'full' | 'stepup' | 'admin' | 'admin-stepup';

export interface RawRequest {
  method: string;
  /** Path and query, e.g. `/api/v1/session?x=1`. */
  url: string;
  headers: Record<string, string | undefined>;
  ip: string;
  body: string;
}

export interface Reply { status: number; headers: Record<string, string>; cookies: string[]; body: string }

export interface Ctx {
  app: App;
  method: string;
  path: string;
  query: URLSearchParams;
  params: Record<string, string>;
  headers: Record<string, string | undefined>;
  ip: string;
  body: Record<string, unknown>;
  cookies: Record<string, string>;
  /** Set on routes above `public`. */
  session: Session;
  account: Account;
  /** Cookies to send back. */
  setCookies: string[];
}

export type Handler = (c: Ctx) => Promise<unknown> | unknown;
export interface Route { method: 'GET' | 'POST' | 'DELETE'; path: string; auth: Auth; handler: Handler; /** OAuth routes: form bodies, no protocol header, no Origin rule. */ oauth?: boolean; /** Counted against the per-address limit. */ authRoute?: boolean }

/** A handler returns this to choose the status or add headers; anything else is a 200 JSON body. */
export class Out {
  constructor(public readonly body: unknown, public readonly status = 200, public readonly headers: Record<string, string> = {}) {}
}

export const secure = (app: App): boolean => app.config.issuer.startsWith('https:');
export const sessionCookie = (app: App): string => (secure(app) ? '__Host-pevv_id' : 'pevv_id');
export const deviceCookie = (app: App): string => (secure(app) ? '__Host-pevv_dev' : 'pevv_dev');

export function cookie(app: App, name: string, value: string, maxAge: number): string {
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure(app) ? '; Secure' : ''}`;
}

/** Give the client its session: a cookie for a browser, the token itself for a program that asked for it. */
export function deliver(c: Ctx, token: string, kind: 'cookie' | 'bearer'): { token?: string } {
  if (kind === 'bearer') return { token };
  c.setCookies.push(cookie(c.app, sessionCookie(c.app), token, SESSION_TTL));
  return {};
}

/** A program may ask for a bearer token; a page may not (browsers send `Origin` on every POST). */
export function sessionKind(c: Ctx): 'cookie' | 'bearer' {
  if (c.body.token !== true) return 'cookie';
  if (c.headers.origin !== undefined) throw forbidden('a page cannot ask for a session token');
  return 'bearer';
}

function parseCookies(h: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (h ?? '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function match(pattern: string, path: string): Record<string, string> | null {
  const a = pattern.split('/'), b = path.split('/');
  if (a.length !== b.length) return null;
  const params: Record<string, string> = {};
  for (let i = 0; i < a.length; i++) {
    if (a[i]!.startsWith(':')) {
      try { params[a[i]!.slice(1)] = decodeURIComponent(b[i]!); } catch { return null; }
      if (!b[i]) return null;
    } else if (a[i] !== b[i]) return null;
  }
  return params;
}

function parseBody(raw: RawRequest, route: Route): Record<string, unknown> {
  if (!raw.body) return {};
  const type = (raw.headers['content-type'] ?? '').split(';')[0]!.trim().toLowerCase();
  if (route.oauth && type === 'application/x-www-form-urlencoded') return Object.fromEntries(new URLSearchParams(raw.body));
  // Only JSON: a cross-site form cannot send it without a preflight, which this server never grants.
  if (type !== 'application/json') throw new ApiError(415, 'bad-content-type', 'send JSON');
  try {
    const v = JSON.parse(raw.body) as unknown;
    if (v && typeof v === 'object' && !Array.isArray(v)) return v as Record<string, unknown>;
  } catch { /* below */ }
  throw bad('the body is not a JSON object');
}

export const SECURITY_HEADERS: Record<string, string> = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
};

export async function handle(app: App, routes: readonly Route[], raw: RawRequest): Promise<Reply> {
  const headers: Record<string, string> = { ...SECURITY_HEADERS, 'cache-control': 'no-store', 'content-type': 'application/json' };
  if (secure(app)) headers['strict-transport-security'] = 'max-age=31536000';
  const cookies: string[] = [];
  try {
    const url = new URL(raw.url, 'http://x');
    let route: Route | undefined;
    let params: Record<string, string> = {};
    let pathExists = false;
    for (const r of routes) {
      const m = match(r.path, url.pathname);
      if (!m) continue;
      pathExists = true;
      if (r.method === raw.method) { route = r; params = m; break; }
    }
    if (!route) throw new ApiError(pathExists ? 405 : 404, pathExists ? 'method' : 'not-found', pathExists ? 'method not allowed' : 'no such route');

    const origin = raw.headers.origin;
    if (!route.oauth) {
      const proto = raw.headers['pevv-protocol'];
      if (proto !== undefined && proto !== PROTOCOL) throw bad(`this server speaks ${PROTOCOL}`, 'protocol');
      if (route.method !== 'GET' && origin !== undefined && origin !== app.config.issuer) throw forbidden('wrong origin', 'origin');
    }
    if (route.authRoute) app.address.take(raw.ip, app.now());

    const c: Ctx = {
      app, method: raw.method, path: url.pathname, query: url.searchParams, params, headers: raw.headers, ip: raw.ip,
      body: parseBody(raw, route), cookies: parseCookies(raw.headers.cookie), setCookies: cookies,
      session: undefined as unknown as Session, account: undefined as unknown as Account,
    };

    if (route.auth !== 'public') {
      const bearer = /^Bearer (pvs_[A-Za-z0-9_-]+)$/.exec(raw.headers.authorization ?? '')?.[1];
      const fromCookie = c.cookies[sessionCookie(app)];
      const token = bearer ?? fromCookie;
      const s = token ? findSession(app, token) : undefined;
      // A token made for one channel does not work through the other.
      if (!s || s.kind !== (bearer ? 'bearer' : 'cookie')) throw unauthorized();
      // A cookie goes along with requests the page did not make, so a change needs the page's own origin.
      if (!bearer && route.method !== 'GET' && origin !== app.config.issuer) throw forbidden('wrong origin', 'origin');
      c.session = s;
      c.account = app.account(s.account_id)!;
      if (route.auth !== 'session' && s.state !== 'full') throw unauthorized('finish signing in with your second factor', 'second-factor');
      if ((route.auth === 'admin' || route.auth === 'admin-stepup') && c.account.role !== 'admin') throw forbidden('only an administrator can do this');
      if ((route.auth === 'stepup' || route.auth === 'admin-stepup') && !steppedUp(app, s)) throw forbidden('confirm it is you first', 'step-up-required');
    }

    const result = await route.handler(c);
    const out = result instanceof Out ? result : new Out(result ?? { ok: true });
    return { status: out.status, headers: { ...headers, ...out.headers }, cookies, body: typeof out.body === 'string' ? out.body : JSON.stringify(out.body) };
  } catch (e) {
    const api = e instanceof ApiError ? e : new ApiError(500, 'internal', 'something went wrong');
    if (!(e instanceof ApiError)) console.error('pevv-id: request failed:', e instanceof Error ? e.message : 'unknown error');
    if (api.retryAfter !== undefined) headers['retry-after'] = String(Math.max(1, Math.ceil(api.retryAfter)));
    const body = route_is_oauth(routes, raw) ? { error: api.code, error_description: api.message } : { error: api.code, message: api.message };
    return { status: api.status, headers, cookies, body: JSON.stringify(body) };
  }
}

function route_is_oauth(routes: readonly Route[], raw: RawRequest): boolean {
  const path = raw.url.split('?')[0]!;
  return routes.some((r) => r.oauth && match(r.path, path));
}

/** A string field of the body, bounded. */
export function str(c: Ctx, key: string, max = 4096, required = true): string {
  const v = c.body[key];
  if (v === undefined || v === null || v === '') {
    if (required) throw bad(`"${key}" is required`);
    return '';
  }
  if (typeof v !== 'string' || v.length > max) throw bad(`"${key}" is not a valid value`);
  return v;
}

export function strList(c: Ctx, key: string, maxItems = 64, maxLength = 200): string[] {
  const v = c.body[key];
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length > maxItems || v.some((x) => typeof x !== 'string' || !x || x.length > maxLength)) throw bad(`"${key}" must be a list of short strings`);
  return [...new Set(v as string[])];
}
