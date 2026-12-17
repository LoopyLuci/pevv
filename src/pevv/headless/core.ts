/**
 * Headless PEVV: the vault engine without a UI, for programs that need secrets and have no person at the keyboard
 * (build runners, fabric nodes, mail servers). It adds no cryptography and no file format: it opens the same
 * `VaultFile` with the same functions as every other client (`vault.ts`) and resolves the same environments as the
 * desktop `pevv run` (`cli.ts`).
 *
 * Plaintext lives only in this object's memory while it is unlocked. Nothing here touches the disk or the network:
 * storage is an injected interface (`VaultStorage`), and the Node program in `node.ts` supplies a file.
 *
 * Errors carry a short code and a fixed message; they never contain a value, a key, or a vault entry's text.
 */
import { type CliVault, resolveCliEnv } from '../cli';
import { type Entry, type EntryData, type VaultFile, type VaultMeta, ENV_NAME, applyEdit, emptyEntry, entrySecret } from '../model';
import {
  type Decrypted, type Session,
  decryptAll, endSession, putEntry, unlockWithPassword, unlockWithUsbKey, validateFile,
} from '../vault';

export const PROTOCOL = 'pevv-headless/1';

export type ErrorCode =
  | 'bad-request' | 'not-found' | 'ambiguous' | 'locked' | 'read-only' | 'wrong-credentials' | 'bad-vault' | 'conflict' | 'io';

export class HeadlessError extends Error {
  constructor(readonly code: ErrorCode, message: string) { super(message); this.name = 'HeadlessError'; }
}

/** Where the ciphertext lives. `write` must be atomic and must refuse (`conflict`) if the stored file's rev moved on. */
export interface VaultStorage {
  read(): Promise<string>;
  write(text: string, expectRev: number): Promise<void>;
}

export type Unlock =
  | { kind: 'key-file'; text: string }
  | { kind: 'password'; password: string };

/** A name such as `prod` or `project-api`; the same shape `pevv run` accepts. */
const NAME = /^[\w.:-]{1,64}$/;
/** Fields of an item that `get` and `set` may reach by name. Passkey items and their key material are never reachable. */
const FIELDS = new Set([
  'password', 'username', 'site', 'value', 'key', 'notes', 'totp', 'privateKey', 'publicKey', 'passphrase', 'email', 'phone', 'number', 'service',
]);
const MAX_VALUE = 256 * 1024;

export interface Ref { kind: 'env'; env: string | null; name: string }
export interface ItemRef { kind: 'item'; title: string; field: string | null }

/** `env:prod/DATABASE_URL`, `env:DATABASE_URL` (the active environment), `item:Mail DKIM example.com#notes`. */
export function parseRef(ref: unknown): Ref | ItemRef {
  if (typeof ref !== 'string' || ref.length > 300) throw new HeadlessError('bad-request', 'bad reference');
  if (ref.startsWith('env:')) {
    const rest = ref.slice(4);
    const slash = rest.indexOf('/');
    const env = slash < 0 ? null : rest.slice(0, slash);
    const name = slash < 0 ? rest : rest.slice(slash + 1);
    if ((env !== null && !NAME.test(env)) || !ENV_NAME.test(name)) throw new HeadlessError('bad-request', 'bad reference');
    return { kind: 'env', env, name };
  }
  if (ref.startsWith('item:')) {
    const rest = ref.slice(5);
    const hash = rest.lastIndexOf('#');
    const title = hash < 0 ? rest : rest.slice(0, hash);
    const field = hash < 0 ? null : rest.slice(hash + 1);
    if (!title || (field !== null && !FIELDS.has(field))) throw new HeadlessError('bad-request', 'bad reference');
    return { kind: 'item', title, field };
  }
  throw new HeadlessError('bad-request', 'bad reference');
}

export interface Status { protocol: string; vault: string; rev: number; entries: number; environments: string[]; activeEnv: string; writable: boolean; warnings: number }

export class HeadlessVault {
  private session: Session | null;
  private file: VaultFile;
  private dec: Decrypted;
  private lastText: string;

  private constructor(private readonly storage: VaultStorage, readonly writable: boolean, session: Session, file: VaultFile, dec: Decrypted, text: string) {
    this.session = session; this.file = file; this.dec = dec; this.lastText = text;
  }

  static async open(storage: VaultStorage, unlock: Unlock, opts: { writable?: boolean } = {}): Promise<HeadlessVault> {
    const text = await readText(storage);
    const file = parse(text);
    let session: Session;
    try {
      session = unlock.kind === 'key-file' ? await unlockWithUsbKey(file, unlock.text) : await unlockWithPassword(file, unlock.password);
    } catch (e) {
      if (e instanceof Error && e.message.startsWith('That ')) throw new HeadlessError('bad-request', e.message);
      throw new HeadlessError('wrong-credentials', 'the key or password does not open this vault');
    }
    try {
      return new HeadlessVault(storage, !!opts.writable, session, file, await decryptAll(file, session), text);
    } catch {
      endSession(session);
      throw new HeadlessError('bad-vault', 'the vault could not be decrypted');
    }
  }

  /** Re-read the file when someone else (the desktop app, a sync) changed it. */
  private async fresh(): Promise<Decrypted> {
    if (!this.session) throw new HeadlessError('locked', 'the vault is locked');
    const text = await readText(this.storage);
    if (text !== this.lastText) {
      const file = parse(text);
      if (file.id !== this.file.id) throw new HeadlessError('bad-vault', 'the file is a different vault now');
      try { this.dec = await decryptAll(file, this.session); } catch { this.lock(); throw new HeadlessError('locked', 'the vault key changed; unlock again'); }
      this.file = file; this.lastText = text;
    }
    return this.dec;
  }

  lock(): void { endSession(this.session); this.session = null; this.dec = { entries: [], meta: this.dec.meta, totp: null, warnings: [] }; }
  get locked(): boolean { return this.session === null; }

  async status(): Promise<Status> {
    const d = await this.fresh();
    return { protocol: PROTOCOL, vault: this.file.id, rev: this.file.rev, entries: d.entries.filter((e) => e.type !== 'passkey').length, environments: [...d.meta.environments], activeEnv: d.meta.activeEnv, writable: this.writable, warnings: d.warnings.length };
  }

  private view(d: Decrypted): CliVault {
    const m = d.meta;
    const byEnv = (env: string): Record<string, string> => {
      const out: Record<string, string> = {};
      for (const e of d.entries) if (e.type === 'env' && (e.env ?? 'dev') === env && e.name) out[e.name] = e.value ?? '';
      return out;
    };
    return {
      hasEnv: (n) => m.environments.includes(n),
      activeEnv: () => m.activeEnv,
      envForProgram: (pid) => { const l = m.projectEnv?.[pid]; return l && m.environments.includes(l) ? l : m.activeEnv; },
      envVars: byEnv,
    };
  }

  /** Names only (no values) of the variables a selection would hand out, for dry runs and audits. */
  async names(sel: Selection = {}): Promise<{ names: string[]; sources: Array<{ kind: string; name: string; env: string }> }> {
    const r = this.resolve(await this.fresh(), sel);
    return { names: r.vars.map((v) => v.name).sort(), sources: r.sources };
  }

  /** The variables of the named projects and environments, merged like `pevv run` (later sources win). */
  async env(sel: Selection = {}): Promise<{ vars: Record<string, string>; sources: Array<{ kind: string; name: string; env: string }> }> {
    const r = this.resolve(await this.fresh(), sel);
    const vars: Record<string, string> = {};
    for (const v of r.vars) vars[v.name] = v.value;
    return { vars, sources: r.sources };
  }

  private resolve(d: Decrypted, sel: Selection): ReturnType<typeof resolveCliEnv> {
    let r: ReturnType<typeof resolveCliEnv>;
    try { r = resolveCliEnv(this.view(d), { projects: sel.projects ?? [], envs: sel.envs ?? [] }); } catch (e) {
      const code = e instanceof Error ? e.message : '';
      if (code === 'no-such-env') throw new HeadlessError('not-found', 'no such environment');
      throw new HeadlessError('bad-request', 'bad selection');
    }
    if (sel.only) {
      const want = new Set(sel.only);
      const missing = [...want].filter((n) => !r.vars.some((v) => v.name === n));
      if (missing.length) throw new HeadlessError('not-found', `variable not found: ${missing.slice(0, 5).join(', ')}`);
      r = { ...r, vars: r.vars.filter((v) => want.has(v.name)) };
    }
    return r;
  }

  /** One value by reference. */
  async get(ref: unknown): Promise<string> {
    const d = await this.fresh();
    const r = parseRef(ref);
    if (r.kind === 'env') {
      const env = r.env ?? d.meta.activeEnv;
      const e = d.entries.find((x) => x.type === 'env' && (x.env ?? 'dev') === env && x.name === r.name);
      if (!e) throw new HeadlessError('not-found', 'no such variable');
      return e.value ?? '';
    }
    const e = this.findItem(d, r.title);
    const v = r.field ? (e as unknown as Record<string, unknown>)[r.field] : entrySecret(e);
    if (typeof v !== 'string') throw new HeadlessError('not-found', 'the item has no such field');
    return v;
  }

  private findItem(d: Decrypted, title: string): Entry {
    const hits = d.entries.filter((e) => e.type !== 'passkey' && e.title === title);
    if (hits.length === 0) throw new HeadlessError('not-found', 'no such item');
    if (hits.length > 1) throw new HeadlessError('ambiguous', 'more than one item has that title');
    return hits[0]!;
  }

  /** Create or update one value. Needs `writable`. Reads the file again first, so a change made elsewhere is kept. */
  async set(ref: unknown, value: unknown, kind: 'note' | 'apikey' = 'note'): Promise<{ rev: number }> {
    if (!this.writable) throw new HeadlessError('read-only', 'this session may not write');
    if (typeof value !== 'string' || value.length > MAX_VALUE) throw new HeadlessError('bad-request', 'bad value');
    const d = await this.fresh();
    const session = this.session!;
    const r = parseRef(ref);
    let meta: VaultMeta = d.meta;
    let id: string | null = null;
    let data: EntryData;
    if (r.kind === 'env') {
      const env = r.env ?? meta.activeEnv;
      if (!meta.environments.includes(env)) meta = { ...meta, environments: [...meta.environments, env] };
      const prev = d.entries.find((x) => x.type === 'env' && (x.env ?? 'dev') === env && x.name === r.name);
      id = prev?.id ?? null;
      data = prev ? applyEdit(stripId(prev), { value }) : { ...emptyEntry('env'), name: r.name, value, env, title: r.name };
    } else {
      const field = r.field ?? (kind === 'apikey' ? 'key' : 'notes');
      const hits = d.entries.filter((e) => e.type !== 'passkey' && e.title === r.title);
      if (hits.length > 1) throw new HeadlessError('ambiguous', 'more than one item has that title');
      if (hits[0]) { id = hits[0].id; data = applyEdit(stripId(hits[0]), { [field]: value } as Partial<EntryData>); }
      else data = { ...emptyEntry(kind), title: r.title, [field]: value } as EntryData;
    }
    const out = await putEntry(this.file, session, meta, id, data);
    await this.storage.write(`${JSON.stringify(out.file)}\n`, this.file.rev);
    this.lastText = await readText(this.storage);
    this.file = out.file;
    this.dec = await decryptAll(out.file, session);
    return { rev: out.file.rev };
  }
}

export interface Selection { projects?: string[]; envs?: string[]; only?: string[] }

function stripId(e: Entry): EntryData {
  const { id: _id, ver: _ver, ...rest } = e;
  return rest;
}

async function readText(s: VaultStorage): Promise<string> {
  try { return await s.read(); } catch { throw new HeadlessError('io', 'the vault file could not be read'); }
}

function parse(text: string): VaultFile {
  let j: unknown;
  try { j = JSON.parse(text); validateFile(j); } catch { throw new HeadlessError('bad-vault', 'not a PEVV vault file'); }
  return j as VaultFile;
}
