#!/usr/bin/env node
/**
 * `pevv-headless`: the Node program around `core.ts`. Reads one vault file, unlocks it with a key file or a password,
 * and answers `pevv-headless/1` requests on stdin/stdout (`serve`) or does one thing (`env`, `names`, `get`, `set`,
 * `run`, `provision`). Built to a single file by `scripts/build-headless.mjs`.
 *
 * Never prints a value except where the command exists to do so (`env`, `get`, the `serve` replies). Never logs one.
 */
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import { createInterface } from 'node:readline';
import { serializeDotenv } from '../model';
import { type VaultFile } from '../model';
import { type Unlock, HeadlessError, HeadlessVault, type VaultStorage } from './core';
import { MAX_LINE, handle, selection } from './protocol';
import { provision } from './provision';
import { decryptAll, unlockWithPassword, unlockWithUsbKey, validateFile } from '../vault';

const USAGE = `pevv-headless: use a PEVV vault without a screen.

  pevv-headless serve     --vault FILE UNLOCK [--writable]      JSON lines on stdin/stdout (docs/INTEGRATION.md)
  pevv-headless env       --vault FILE UNLOCK [--project P]... [--env E]... [--only NAME]... [--format json|dotenv]
  pevv-headless names     --vault FILE UNLOCK [--project P]... [--env E]...   (names only, no values)
  pevv-headless get REF   --vault FILE UNLOCK
  pevv-headless set REF   --vault FILE UNLOCK [--kind note|apikey]   (value on stdin; vault must be opened with --writable)
  pevv-headless run       --vault FILE UNLOCK [--project P]... [--env E]... -- COMMAND [ARGS...]
  pevv-headless provision --vault FILE UNLOCK --out FILE --key-out FILE [--env E]... [--item TITLE]... [--name LABEL]

UNLOCK is one of:  --key-file FILE | --password-stdin | --password-env NAME
(or the environment: PEVV_VAULT, PEVV_KEY_FILE). REF is  env:ENV/NAME  or  item:TITLE#field.
Exit codes: 0 ok, 2 usage, 3 cannot unlock, 4 not found, 1 anything else.`;

class Usage extends Error {}

interface Args { cmd: string; pos: string[]; one: Map<string, string>; many: Map<string, string[]>; flags: Set<string>; rest: string[] }

const VALUE = new Set(['vault', 'key-file', 'password-env', 'out', 'key-out', 'name', 'kind', 'format']);
const MULTI = new Set(['project', 'env', 'only', 'item']);
const BOOL = new Set(['password-stdin', 'writable', 'help']);

export function parseArgs(argv: string[]): Args {
  const a: Args = { cmd: '', pos: [], one: new Map(), many: new Map(), flags: new Set(), rest: [] };
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i]!;
    if (t === '--') { a.rest = argv.slice(i + 1); break; }
    if (t.startsWith('--')) {
      const k = t.slice(2);
      if (BOOL.has(k)) a.flags.add(k);
      else if (VALUE.has(k) || MULTI.has(k)) {
        const v = argv[++i];
        if (v === undefined) throw new Usage(`--${k} needs a value`);
        if (MULTI.has(k)) a.many.set(k, [...(a.many.get(k) ?? []), v]); else a.one.set(k, v);
      } else throw new Usage(`unknown option ${t}`);
    } else if (!a.cmd) a.cmd = t; else a.pos.push(t);
  }
  return a;
}

/** A vault file on disk. Writes are atomic (temp file, then rename), owner-only, under a lock file, and refuse if the rev moved. */
export function fileStorage(path: string): VaultStorage {
  return {
    read: async () => fs.promises.readFile(path, 'utf8'),
    write: async (text, expectRev) => {
      const lock = `${path}.lock`;
      let fd: number | null = null;
      for (let i = 0; i < 50 && fd === null; i++) {
        try { fd = fs.openSync(lock, 'wx', 0o600); } catch {
          try { if (Date.now() - fs.statSync(lock).mtimeMs > 30_000) fs.unlinkSync(lock); } catch { /* raced */ }
          await new Promise((r) => setTimeout(r, 100));
        }
      }
      if (fd === null) throw new HeadlessError('conflict', 'the vault file is locked by another writer');
      const tmp = `${path}.${process.pid}.tmp`;
      try {
        const cur = JSON.parse(fs.readFileSync(path, 'utf8')) as { rev?: number };
        if (cur.rev !== expectRev) throw new HeadlessError('conflict', 'the vault file changed; try again');
        fs.writeFileSync(tmp, text, { mode: 0o600 });
        fs.renameSync(tmp, path);
      } finally {
        try { fs.unlinkSync(tmp); } catch { /* renamed */ }
        fs.closeSync(fd);
        try { fs.unlinkSync(lock); } catch { /* gone */ }
      }
    },
  };
}

function readKeyFile(path: string): string {
  if (process.platform !== 'win32') {
    const mode = fs.statSync(path).mode & 0o077;
    if (mode) throw new HeadlessError('bad-vault', 'the key file must not be readable by others (chmod 600)');
  }
  return fs.readFileSync(path, 'utf8');
}

async function firstLine(): Promise<string> {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  for await (const line of rl) { rl.close(); return line; }
  throw new Usage('no password on stdin');
}

async function unlockFrom(a: Args, env: NodeJS.ProcessEnv): Promise<{ unlock: Unlock; path: string }> {
  const path = a.one.get('vault') ?? env.PEVV_VAULT;
  if (!path) throw new Usage('--vault FILE (or PEVV_VAULT) is required');
  const keyFile = a.one.get('key-file') ?? env.PEVV_KEY_FILE;
  if (a.flags.has('password-stdin')) return { path, unlock: { kind: 'password', password: await firstLine() } };
  if (a.one.has('password-env')) {
    const v = env[a.one.get('password-env')!];
    if (!v) throw new Usage('that environment variable is empty');
    return { path, unlock: { kind: 'password', password: v } };
  }
  if (keyFile) return { path, unlock: { kind: 'key-file', text: readKeyFile(keyFile) } };
  throw new Usage('give --key-file, --password-stdin or --password-env');
}

async function readAll(stream: NodeJS.ReadableStream): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of stream) chunks.push(Buffer.from(c as Uint8Array));
  return Buffer.concat(chunks).toString('utf8');
}

function writeNew(path: string, text: string): void {
  fs.writeFileSync(path, text, { mode: 0o600, flag: 'wx' });
}

export async function main(argv: string[], io: { stdout: NodeJS.WritableStream; stderr: NodeJS.WritableStream; env: NodeJS.ProcessEnv }): Promise<number> {
  const out = (s: string) => io.stdout.write(s);
  const err = (s: string) => io.stderr.write(`${s}\n`);
  try {
    const a = parseArgs(argv);
    if (!a.cmd || a.flags.has('help') || a.cmd === 'help') { err(USAGE); return a.cmd ? 0 : 2; }
    if (a.cmd === 'serve' && a.flags.has('password-stdin')) throw new Usage('serve reads requests on stdin: use --key-file or --password-env');
    const { unlock, path } = await unlockFrom(a, io.env);
    const storage = fileStorage(path);
    const sel = { projects: a.many.get('project') ?? [], envs: a.many.get('env') ?? [], only: a.many.get('only') ?? [] };
    const writable = a.flags.has('writable') || a.cmd === 'set';
    const open = () => HeadlessVault.open(storage, unlock, { writable });
    switch (a.cmd) {
      case 'serve': {
        if (a.flags.has('password-stdin')) throw new Usage('serve reads requests on stdin: use --key-file or --password-env');
        const v = await open();
        const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
        for await (const line of rl) {
          if (!line.trim()) continue;
          const { res, quit } = await handle(v, line);
          out(`${JSON.stringify(res)}\n`);
          if (quit) break;
        }
        v.lock();
        return 0;
      }
      case 'env': {
        const v = await open();
        const { vars } = await v.env(sel.only.length ? sel : { projects: sel.projects, envs: sel.envs });
        const fmt = a.one.get('format') ?? 'json';
        if (fmt === 'dotenv') out(serializeDotenv(Object.entries(vars).map(([name, value]) => ({ name, value }))));
        else if (fmt === 'json') out(`${JSON.stringify(vars)}\n`);
        else throw new Usage('--format is json or dotenv');
        return 0;
      }
      case 'names': {
        const v = await open();
        out(`${JSON.stringify((await v.names({ projects: sel.projects, envs: sel.envs })).names)}\n`);
        return 0;
      }
      case 'get': {
        if (a.pos.length !== 1) throw new Usage('get REF');
        out(await (await open()).get(a.pos[0]));
        return 0;
      }
      case 'set': {
        if (a.pos.length !== 1) throw new Usage('set REF (value on stdin)');
        let value = await readAll(process.stdin);
        if (value.endsWith('\n')) value = value.slice(value.endsWith('\r\n') ? -2 : -1) === '\r\n' ? value.slice(0, -2) : value.slice(0, -1);
        const kind = a.one.get('kind') ?? 'note';
        if (kind !== 'note' && kind !== 'apikey') throw new Usage('--kind is note or apikey');
        const r = await (await open()).set(a.pos[0], value, kind);
        err(`written, rev ${r.rev}`);
        return 0;
      }
      case 'run': {
        if (!a.rest.length) throw new Usage('run needs a command after --');
        const v = await open();
        const { vars } = await v.env({ projects: sel.projects, envs: sel.envs });
        const childEnv: NodeJS.ProcessEnv = { ...io.env };
        const replaced = Object.keys(vars).filter((k) => k in childEnv && childEnv[k] !== vars[k]);
        if (replaced.length) err(`pevv-headless: the vault replaces ${replaced.length} variable(s): ${replaced.join(', ')}`);
        Object.assign(childEnv, vars);
        v.lock();
        const code = await new Promise<number>((resolve) => {
          const c = spawn(a.rest[0]!, a.rest.slice(1), { env: childEnv, stdio: 'inherit', shell: false });
          c.on('error', () => { err('pevv-headless: could not start the command'); resolve(127); });
          c.on('exit', (code, sig) => resolve(code ?? (sig ? 128 + 15 : 1)));
        });
        return code;
      }
      case 'provision': {
        const outFile = a.one.get('out'), keyOut = a.one.get('key-out');
        if (!outFile || !keyOut) throw new Usage('--out FILE and --key-out FILE are required');
        const text = fs.readFileSync(path, 'utf8');
        const file = JSON.parse(text) as unknown;
        validateFile(file);
        const vf = file as VaultFile;
        const session = unlock.kind === 'key-file' ? await unlockWithUsbKey(vf, unlock.text) : await unlockWithPassword(vf, unlock.password);
        const dec = await decryptAll(vf, session);
        const r = await provision(dec, { envs: a.many.get('env') ?? [], items: a.many.get('item') ?? [], name: a.one.get('name') ?? 'service' });
        writeNew(outFile, `${JSON.stringify(r.file)}\n`);
        try { writeNew(keyOut, r.keyText); } catch (e) { fs.unlinkSync(outFile); throw e; }
        err(`provisioned ${r.copied} item(s) into a new vault; the key file is the only way to open it`);
        return 0;
      }
      default: throw new Usage(`unknown command ${a.cmd}`);
    }
  } catch (e) {
    if (e instanceof Usage) { err(`pevv-headless: ${e.message}\n${USAGE}`); return 2; }
    if (e instanceof HeadlessError) { err(`pevv-headless: ${e.message}`); return e.code === 'wrong-credentials' || e.code === 'bad-vault' ? 3 : e.code === 'not-found' ? 4 : 1; }
    const code = (e as { code?: string }).code;
    err(`pevv-headless: ${code === 'EEXIST' ? 'an output file already exists (never overwritten)' : code === 'ENOENT' ? 'a file was not found' : 'failed'}`);
    return 1;
  }
}

export { MAX_LINE, selection };

// Run only when this file is the program, not when a test imports it.
if (process.argv[1] && /pevv-headless(\.mjs)?$/.test(process.argv[1].replace(/\\/g, '/'))) {
  main(process.argv.slice(2), { stdout: process.stdout, stderr: process.stderr, env: process.env }).then((c) => process.exit(c));
}
