/** Rules about accounts that more than one route needs. */
import { server as opaque } from '@serenity-kit/opaque';
import type { Account, App } from './app';
import { bad, conflict } from './errors';
import { newId } from './suite';

/** DevPlat's name rule, plus the words that are routes there or here. */
const RESERVED = new Set(['api', 'v2', 'admin', 'assets', 'login', 'register', 'logout', 'settings', 'explore', 'new', 'orgs', 'notifications', 'search', 'help', 'import',
  'dashboard', 'pages', 'static', 'oauth', 'device', 'recover', 'verify', 'account', 'packages', 'repos', 'environments', 'mcp', 'federation', 'federated', 'system', 'root']);

export function checkName(name: string): string {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name) || name.endsWith('.') || name.includes('..') || /\.(git|hg)$/i.test(name)) {
    throw bad('a name uses letters, digits, "-", "_" and ".", starts with a letter or digit and is at most 64 characters', 'bad-name');
  }
  if (RESERVED.has(name.toLowerCase())) throw bad('that name is reserved', 'bad-name');
  return name;
}

export function checkEmail(email: string, required: boolean): string {
  const e = email.trim();
  if (!e) {
    if (required) throw bad('an email address is required', 'bad-email');
    return '';
  }
  if (e.length > 254 || !/^[^\s@<>()[\]\\,;:"]+@[^\s@<>()[\]\\,;:"]+\.[^\s@<>()[\]\\,;:"]+$/.test(e)) throw bad('that is not an email address', 'bad-email');
  return e;
}

export function nameTaken(app: App, name: string): boolean {
  const n = name.toLowerCase();
  return !!(app.db.get('SELECT 1 FROM accounts WHERE name_lower = ?', n) || app.db.get('SELECT 1 FROM orgs WHERE name_lower = ?', n) || app.db.get('SELECT 1 FROM retired_names WHERE name_lower = ?', n));
}

/** An OPAQUE message: base64url text of a plausible length. The library checks the rest. */
export function opaqueText(v: string): string {
  if (!/^[A-Za-z0-9_-]{16,1024}$/.test(v)) throw bad('not a valid sign-in message');
  return v;
}

export function registrationResponse(app: App, name: string, request: string): string {
  try {
    return opaque.createRegistrationResponse({ serverSetup: app.keys.file.opaqueSetup, userIdentifier: name.toLowerCase(), registrationRequest: opaqueText(request) }).registrationResponse;
  } catch {
    throw bad('not a valid registration message');
  }
}

export interface NewAccount { name: string; email: string; emailVerified: boolean; displayName: string; role: 'user' | 'admin'; record: string }

export function insertAccount(app: App, a: NewAccount): Account {
  if (nameTaken(app, a.name)) throw conflict('that name is taken', 'name-taken');
  const id = newId();
  const taken = a.emailVerified && app.db.get('SELECT 1 FROM accounts WHERE email_lower = ? AND email_verified = 1', a.email.toLowerCase());
  app.db.run('INSERT INTO accounts(id, name, name_lower, email, email_lower, email_verified, display_name, role, created, record) VALUES(?,?,?,?,?,?,?,?,?,?)',
    id, a.name, a.name.toLowerCase(), a.email, a.email.toLowerCase(), a.emailVerified && !taken ? 1 : 0, a.displayName, a.role, app.now(),
    app.sealField('accounts', 'record', id, opaqueText(a.record)));
  return app.account(id)!;
}

export function setRecord(app: App, accountId: string, record: string): void {
  app.db.run('UPDATE accounts SET record = ? WHERE id = ?', app.sealField('accounts', 'record', accountId, opaqueText(record)), accountId);
}

export interface Factors { totp: boolean; passkeys: number; recoveryLeft: number }

export function factorsOf(app: App, a: Account): Factors {
  return {
    totp: !!a.totp_confirmed,
    passkeys: app.db.get<{ n: number }>('SELECT COUNT(*) AS n FROM passkeys WHERE account_id = ?', a.id)!.n,
    recoveryLeft: app.db.get<{ n: number }>('SELECT COUNT(*) AS n FROM recovery_codes WHERE account_id = ?', a.id)!.n,
  };
}

export const hasSecondFactor = (f: Factors): boolean => f.totp || f.passkeys > 0;

/** End what lets programs act for an account: refresh tokens, API tokens and, if asked, devices. */
export function revokeGrants(app: App, accountId: string, devices: boolean): void {
  app.db.run('UPDATE grants SET revoked = 1 WHERE account_id = ?', accountId);
  app.db.run('DELETE FROM api_tokens WHERE account_id = ?', accountId);
  if (devices) {
    app.db.run('DELETE FROM devices WHERE account_id = ?', accountId);
    app.db.run('DELETE FROM device_requests WHERE account_id = ?', accountId);
  }
}

/** Is this the only enabled administrator? */
export function lastAdmin(app: App, a: Account): boolean {
  return a.role === 'admin' && !a.disabled && app.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM accounts WHERE role = 'admin' AND disabled = 0")!.n <= 1;
}

export function soleOwnerOf(app: App, accountId: string): string | undefined {
  return app.db.get<{ name: string }>(
    "SELECT o.name FROM orgs o JOIN org_members m ON m.org_id = o.id WHERE m.account_id = ? AND m.role = 'owner' AND (SELECT COUNT(*) FROM org_members x WHERE x.org_id = o.id AND x.role = 'owner') = 1", accountId)?.name;
}

export function publicAccount(a: Account) {
  return { id: a.id, name: a.name, email: a.email, emailVerified: !!a.email_verified, displayName: a.display_name, role: a.role, disabled: !!a.disabled, created: a.created };
}
