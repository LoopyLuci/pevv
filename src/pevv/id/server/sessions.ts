/** Sessions. A token is 256 random bits; only its hash is stored. */
import type { App } from './app';
import { newId, secret, sha256hex } from './suite';

export const SESSION_TTL = 12 * 3600;
export const SESSION_IDLE = 3600;
export const MFA_TTL = 300;
export const STEPUP_TTL = 300;

export interface Session {
  id: string; account_id: string; state: 'mfa' | 'full'; kind: 'cookie' | 'bearer'; created: number; last_used: number; expires: number;
  stepup_at: number; amr: string; ip: string; agent: string;
}

export interface NewSession { accountId: string; state: 'mfa' | 'full'; kind: 'cookie' | 'bearer'; amr: string; ip: string; agent: string }

export function createSession(app: App, s: NewSession): { token: string; session: Session } {
  const now = app.now();
  const id = newId();
  const token = secret('pvs_');
  app.db.run('INSERT INTO sessions(id, token_hash, account_id, state, kind, created, last_used, expires, stepup_at, amr, ip, agent) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
    id, sha256hex(token), s.accountId, s.state, s.kind, now, now, now + (s.state === 'mfa' ? MFA_TTL : SESSION_TTL), s.state === 'full' ? now : 0, s.amr, s.ip, s.agent.slice(0, 200));
  return { token, session: app.db.get<Session>('SELECT * FROM sessions WHERE id = ?', id)! };
}

/** The live session for a token, or undefined. Disabled accounts have none. */
export function findSession(app: App, token: string): Session | undefined {
  const now = app.now();
  const s = app.db.get<Session>('SELECT s.* FROM sessions s JOIN accounts a ON a.id = s.account_id WHERE s.token_hash = ? AND a.disabled = 0', sha256hex(token));
  if (!s) return undefined;
  if (s.expires <= now || now - s.last_used >= SESSION_IDLE) {
    app.db.run('DELETE FROM sessions WHERE id = ?', s.id);
    return undefined;
  }
  if (now !== s.last_used) app.db.run('UPDATE sessions SET last_used = ? WHERE id = ?', now, s.id);
  return s;
}

/** After a second factor: full, stepped up, and under a new token (the old one dies). */
export function elevate(app: App, s: Session, amr: string): { token: string; session: Session } {
  const now = app.now();
  const token = secret('pvs_');
  app.db.run("UPDATE sessions SET token_hash = ?, state = 'full', stepup_at = ?, amr = ?, expires = CASE WHEN state = 'mfa' THEN ? ELSE expires END WHERE id = ?",
    sha256hex(token), now, mergeAmr(s.amr, amr), now + SESSION_TTL, s.id);
  return { token, session: app.db.get<Session>('SELECT * FROM sessions WHERE id = ?', s.id)! };
}

export const mergeAmr = (a: string, b: string): string => [...new Set([...a.split(' '), ...b.split(' ')])].filter(Boolean).join(' ');

export const steppedUp = (app: App, s: Session): boolean => s.state === 'full' && app.now() - s.stepup_at < STEPUP_TTL;

export function revokeSessions(app: App, accountId: string, keep?: string): void {
  app.db.run('DELETE FROM sessions WHERE account_id = ? AND id <> ?', accountId, keep ?? '');
}
