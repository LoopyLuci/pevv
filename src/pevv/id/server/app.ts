/** Everything a request handler needs: database, keys, settings, limits, mail, clock and the audit log. */
import type { Config } from './config';
import type { Db, Row } from './db';
import type { Keys } from './keys';
import { AddressLimit, Limits } from './limits';
import { MailQueue, makeMailer, type Mailer } from './mail';
import * as audit from './audit';
import { open, seal, secret, sha256hex } from './suite';

export interface Account {
  id: string; name: string; name_lower: string; email: string; email_lower: string; email_verified: number; display_name: string;
  role: 'user' | 'admin'; disabled: number; created: number; record: string; totp_secret: string; totp_confirmed: number; totp_last_step: number;
}

export interface AppOptions {
  db: Db;
  keys: Keys;
  config: Config;
  /** Replace the configured mail transport (tests). */
  mailer?: Mailer | null;
  /** Unix seconds (tests). */
  clock?: () => number;
  /** Sign-in route requests per address per minute. */
  addressLimit?: number;
}

export class App {
  readonly db: Db;
  readonly keys: Keys;
  readonly config: Config;
  readonly limits: Limits;
  readonly address: AddressLimit;
  readonly now: () => number;
  readonly mail: MailQueue | null;

  constructor(o: AppOptions) {
    this.db = o.db;
    this.keys = o.keys;
    this.config = o.config;
    this.now = o.clock ?? (() => Math.floor(Date.now() / 1000));
    this.limits = new Limits(o.db);
    this.address = new AddressLimit(o.addressLimit ?? 60);
    const mailer = o.mailer !== undefined ? o.mailer : makeMailer(o.config.mail);
    this.mail = mailer ? new MailQueue(o.db, mailer, this.now) : null;
  }

  audit(actor: string, action: string, target = '', ip = '', detail: Record<string, unknown> = {}): void {
    audit.append(this.db, this.now(), actor, action, target, ip, detail);
  }

  account(id: string): Account | undefined {
    return this.db.get<Account>('SELECT * FROM accounts WHERE id = ?', id);
  }

  accountByName(name: string): Account | undefined {
    return this.db.get<Account>('SELECT * FROM accounts WHERE name_lower = ?', name.toLowerCase());
  }

  sealField(table: string, column: string, row: string, plain: string): string {
    return seal(this.keys.dataKey, plain, table, column, row);
  }

  openField(table: string, column: string, row: string, sealed: string): string {
    return open(this.keys.dataKey, sealed, table, column, row);
  }

  /** A link under the issuer (never the request's Host header), with the token in the fragment so it is not logged. */
  link(path: string, token: string): string {
    return `${this.config.issuer}${path}#${token}`;
  }

  /** A single-use token sent by mail; only its hash is stored. */
  mailToken(accountId: string, purpose: 'verify' | 'reset' | 'device-link', ttl: number, data: Row = {}): string {
    const t = secret();
    this.db.run('INSERT INTO mail_tokens(hash, account_id, purpose, data, expires) VALUES(?,?,?,?,?)', sha256hex(t), accountId, purpose, JSON.stringify(data), this.now() + ttl);
    return t;
  }

  readMailToken(token: unknown, purpose: string): { hash: string; account: Account; data: Row } | undefined {
    if (typeof token !== 'string') return undefined;
    const hash = sha256hex(token);
    const r = this.db.get<{ account_id: string; data: string }>('SELECT account_id, data FROM mail_tokens WHERE hash = ? AND purpose = ? AND expires > ?', hash, purpose, this.now());
    const account = r && this.account(r.account_id);
    return account && !account.disabled ? { hash, account, data: JSON.parse(r.data) as Row } : undefined;
  }

  send(to: string, subject: string, text: string): void {
    if (to) this.mail?.add({ to, subject: `${this.config.appName}: ${subject}`, text });
  }

  /** Tell an account holder about a change to their security settings. */
  notify(a: Account, what: string): void {
    if (a.email_verified) this.send(a.email, 'security change', `${what} on your account "${a.name}".\n\nIf this was not you, reset your password at ${this.config.issuer}/recover and tell your administrator.`);
  }

  /** Delete what has expired. */
  prune(): void {
    const now = this.now();
    this.db.run('DELETE FROM sessions WHERE expires < ?', now);
    this.db.run('DELETE FROM challenges WHERE expires < ?', now);
    this.db.run('DELETE FROM mail_tokens WHERE expires < ?', now);
    this.db.run('DELETE FROM invites WHERE expires < ?', now);
    this.db.run('DELETE FROM used_jti WHERE expires < ?', now);
    this.db.run('DELETE FROM device_requests WHERE expires < ?', now);
    this.db.run('DELETE FROM refresh_tokens WHERE expires < ?', now);
    this.db.run('DELETE FROM known_devices WHERE last_used < ?', now - 365 * 86_400);
    this.db.run('DELETE FROM devices WHERE expires < ? OR last_used < ?', now, now - 90 * 86_400);
    this.db.run('DELETE FROM grants WHERE code_expires < ? AND id NOT IN (SELECT grant_id FROM refresh_tokens)', now - 86_400);
    this.limits.prune(now);
  }
}
