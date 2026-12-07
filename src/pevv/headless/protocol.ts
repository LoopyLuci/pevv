/**
 * The `pevv-headless/1` wire protocol: one JSON object per line in, one per line out (UTF-8, `\n`).
 *
 *   -> {"id":1,"op":"hello"}
 *   <- {"id":1,"ok":true,"protocol":"pevv-headless/1","vault":"<id>","rev":7,...}
 *   -> {"id":2,"op":"env","projects":["api"],"envs":["prod"],"only":["DATABASE_URL"]}
 *   <- {"id":2,"ok":true,"vars":{"DATABASE_URL":"..."},"sources":[...]}
 *   -> {"id":3,"op":"get","ref":"env:prod/DATABASE_URL"}      <- {"id":3,"ok":true,"value":"..."}
 *   -> {"id":4,"op":"set","ref":"item:Mail DKIM#notes","value":"...","kind":"note"}   (only with --writable)
 *   <- {"id":5,"ok":false,"error":{"code":"not-found","message":"no such variable"}}
 *
 * Ops: hello, status, names (no values), env, get, set, lock. A line over 1 MiB is refused. The reply to a request
 * never echoes the request, so a value sent with `set` does not come back. Full spec: docs/INTEGRATION.md.
 */
import { HeadlessError, HeadlessVault, PROTOCOL, type Selection } from './core';

export const MAX_LINE = 1024 * 1024;

type Req = Record<string, unknown>;
type Res = Record<string, unknown>;

function strings(x: unknown): string[] | undefined {
  if (x === undefined) return undefined;
  if (!Array.isArray(x) || x.length > 64 || !x.every((s) => typeof s === 'string' && s.length <= 300)) throw new HeadlessError('bad-request', 'bad request');
  return x as string[];
}

export function selection(r: Req): Selection {
  const s: Selection = {};
  const p = strings(r.projects), e = strings(r.envs), o = strings(r.only);
  if (p) s.projects = p;
  if (e) s.envs = e;
  if (o) s.only = o;
  return s;
}

export async function handle(v: HeadlessVault, line: string): Promise<{ res: Res; quit: boolean }> {
  let req: Req;
  let id: unknown = null;
  try {
    if (line.length > MAX_LINE) throw new HeadlessError('bad-request', 'request too long');
    try { req = JSON.parse(line) as Req; } catch { throw new HeadlessError('bad-request', 'not JSON'); }
    if (!req || typeof req !== 'object' || Array.isArray(req) || typeof req.op !== 'string') throw new HeadlessError('bad-request', 'bad request');
    if (typeof req.id === 'string' || typeof req.id === 'number') id = req.id;
    switch (req.op) {
      case 'hello': return { res: { id, ok: true, ...(await v.status()) }, quit: false };
      case 'status': return { res: { id, ok: true, ...(await v.status()) }, quit: false };
      case 'names': return { res: { id, ok: true, ...(await v.names(selection(req))) }, quit: false };
      case 'env': return { res: { id, ok: true, ...(await v.env(selection(req))) }, quit: false };
      case 'get': return { res: { id, ok: true, value: await v.get(req.ref) }, quit: false };
      case 'set': {
        const kind = req.kind === undefined ? 'note' : req.kind;
        if (kind !== 'note' && kind !== 'apikey') throw new HeadlessError('bad-request', 'bad request');
        return { res: { id, ok: true, ...(await v.set(req.ref, req.value, kind)) }, quit: false };
      }
      case 'lock': v.lock(); return { res: { id, ok: true }, quit: true };
      default: throw new HeadlessError('bad-request', 'unknown op');
    }
  } catch (e) {
    const err = e instanceof HeadlessError ? e : new HeadlessError('io', 'internal error');
    return { res: { id, ok: false, error: { code: err.code, message: err.message } }, quit: false };
  }
}

export { PROTOCOL };
