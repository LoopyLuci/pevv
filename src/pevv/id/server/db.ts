/** SQLite (Node's built-in `node:sqlite`) and the schema. Migrations are by `PRAGMA user_version`. */
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';

const SCHEMA: string[] = [
  `
  CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
  CREATE TABLE accounts (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, name_lower TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL DEFAULT '', email_lower TEXT NOT NULL DEFAULT '', email_verified INTEGER NOT NULL DEFAULT 0,
    display_name TEXT NOT NULL DEFAULT '', role TEXT NOT NULL DEFAULT 'user', disabled INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL,
    record TEXT NOT NULL, totp_secret TEXT NOT NULL DEFAULT '', totp_confirmed INTEGER NOT NULL DEFAULT 0, totp_last_step INTEGER NOT NULL DEFAULT 0
  );
  CREATE UNIQUE INDEX accounts_verified_email ON accounts(email_lower) WHERE email_verified = 1;
  CREATE TABLE retired_names (name_lower TEXT PRIMARY KEY);
  CREATE TABLE recovery_codes (account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, hash TEXT NOT NULL, PRIMARY KEY (account_id, hash));
  CREATE TABLE passkeys (
    id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, public_key BLOB NOT NULL, counter INTEGER NOT NULL,
    transports TEXT NOT NULL DEFAULT '[]', name TEXT NOT NULL, created INTEGER NOT NULL, last_used INTEGER, backed_up INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE sessions (
    id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    state TEXT NOT NULL, kind TEXT NOT NULL, created INTEGER NOT NULL, last_used INTEGER NOT NULL, expires INTEGER NOT NULL,
    stepup_at INTEGER NOT NULL DEFAULT 0, amr TEXT NOT NULL DEFAULT 'pwd', ip TEXT NOT NULL DEFAULT '', agent TEXT NOT NULL DEFAULT ''
  );
  CREATE TABLE challenges (id TEXT PRIMARY KEY, kind TEXT NOT NULL, account_id TEXT NOT NULL DEFAULT '', data TEXT NOT NULL, expires INTEGER NOT NULL);
  CREATE TABLE mail_tokens (hash TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, purpose TEXT NOT NULL, data TEXT NOT NULL DEFAULT '', expires INTEGER NOT NULL);
  CREATE TABLE invites (hash TEXT PRIMARY KEY, email TEXT NOT NULL DEFAULT '', admin INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, expires INTEGER NOT NULL);
  CREATE TABLE known_devices (hash TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, created INTEGER NOT NULL, last_used INTEGER NOT NULL);
  CREATE TABLE limits (key TEXT PRIMARY KEY, fails INTEGER NOT NULL, window_start INTEGER NOT NULL, blocked_until INTEGER NOT NULL);
  CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, ip TEXT NOT NULL, detail TEXT NOT NULL, hash TEXT NOT NULL);
  CREATE TABLE orgs (id TEXT PRIMARY KEY, name TEXT NOT NULL, name_lower TEXT NOT NULL UNIQUE, created INTEGER NOT NULL);
  CREATE TABLE org_members (org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE, account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, role TEXT NOT NULL, PRIMARY KEY (org_id, account_id));
  CREATE TABLE teams (id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE, name TEXT NOT NULL, name_lower TEXT NOT NULL, UNIQUE (org_id, name_lower));
  CREATE TABLE team_members (team_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE, account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, PRIMARY KEY (team_id, account_id));
  CREATE TABLE audiences (id TEXT PRIMARY KEY, scopes TEXT NOT NULL, groups_claim INTEGER NOT NULL DEFAULT 0, secret_hash TEXT NOT NULL, created INTEGER NOT NULL);
  CREATE TABLE clients (id TEXT PRIMARY KEY, name TEXT NOT NULL, redirect_uris TEXT NOT NULL, audiences TEXT NOT NULL, scopes TEXT NOT NULL, secret_hash TEXT NOT NULL DEFAULT '', alg TEXT NOT NULL, trusted INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
  CREATE TABLE consents (account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE, scopes TEXT NOT NULL, PRIMARY KEY (account_id, client_id));
  CREATE TABLE grants (
    id TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES clients(id) ON DELETE CASCADE, account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
    scopes TEXT NOT NULL, resource TEXT NOT NULL, nonce TEXT NOT NULL, auth_time INTEGER NOT NULL, amr TEXT NOT NULL, created INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0, code_hash TEXT NOT NULL, code_expires INTEGER NOT NULL, code_used INTEGER NOT NULL DEFAULT 0,
    redirect_uri TEXT NOT NULL, challenge TEXT NOT NULL
  );
  CREATE INDEX grants_code ON grants(code_hash);
  CREATE TABLE refresh_tokens (hash TEXT PRIMARY KEY, grant_id TEXT NOT NULL REFERENCES grants(id) ON DELETE CASCADE, created INTEGER NOT NULL, expires INTEGER NOT NULL, rotated_at INTEGER NOT NULL DEFAULT 0);
  CREATE TABLE api_tokens (id TEXT PRIMARY KEY, hash TEXT NOT NULL UNIQUE, account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, name TEXT NOT NULL, audience TEXT NOT NULL, scopes TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, last_used INTEGER);
  CREATE TABLE devices (id TEXT PRIMARY KEY, account_id TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, name TEXT NOT NULL, ed TEXT NOT NULL, ml TEXT NOT NULL, fingerprint TEXT NOT NULL, audience TEXT NOT NULL, scopes TEXT NOT NULL, created INTEGER NOT NULL, last_used INTEGER NOT NULL, expires INTEGER NOT NULL);
  CREATE TABLE device_requests (
    id TEXT PRIMARY KEY, code_hash TEXT NOT NULL UNIQUE, user_code TEXT NOT NULL DEFAULT '', name TEXT NOT NULL, ed TEXT NOT NULL, ml TEXT NOT NULL, fingerprint TEXT NOT NULL,
    audience TEXT NOT NULL, scopes TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 0, activation_hash TEXT NOT NULL DEFAULT '', ip TEXT NOT NULL,
    created INTEGER NOT NULL, expires INTEGER NOT NULL, status TEXT NOT NULL, account_id TEXT NOT NULL DEFAULT '', last_poll INTEGER NOT NULL DEFAULT 0
  );
  CREATE TABLE services (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, ed TEXT NOT NULL, ml TEXT NOT NULL, fingerprint TEXT NOT NULL, grants TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL, last_used INTEGER);
  CREATE TABLE used_jti (jti TEXT PRIMARY KEY, expires INTEGER NOT NULL);
  CREATE TABLE mail_queue (id INTEGER PRIMARY KEY AUTOINCREMENT, recipient TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_try INTEGER NOT NULL);
  `,
];

export type Row = Record<string, unknown>;

export class Db {
  private readonly db: DatabaseSync;

  constructor(path: string) {
    this.db = new DatabaseSync(path);
    this.db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000; PRAGMA secure_delete = ON;');
    const have = (this.db.prepare('PRAGMA user_version').get() as { user_version: number }).user_version;
    if (have > SCHEMA.length) throw new Error('the database was written by a newer pevv-id; upgrade the program');
    for (let v = have; v < SCHEMA.length; v++) this.tx(() => this.db.exec(`${SCHEMA[v]}; PRAGMA user_version = ${v + 1};`));
  }

  run(sql: string, ...params: SQLInputValue[]): number {
    return Number(this.db.prepare(sql).run(...params).changes);
  }

  get<T = Row>(sql: string, ...params: SQLInputValue[]): T | undefined {
    return this.db.prepare(sql).get(...params) as T | undefined;
  }

  all<T = Row>(sql: string, ...params: SQLInputValue[]): T[] {
    return this.db.prepare(sql).all(...params) as T[];
  }

  /** All or nothing. Calls do not nest. */
  tx<T>(f: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const out = f();
      this.db.exec('COMMIT');
      return out;
    } catch (e) {
      this.db.exec('ROLLBACK');
      throw e;
    }
  }

  /** A consistent copy of the whole database, for backups. */
  backupTo(path: string): void {
    this.db.prepare('VACUUM INTO ?').run(path);
  }

  close(): void {
    this.db.close();
  }
}
