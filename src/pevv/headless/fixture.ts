#!/usr/bin/env node
/**
 * TEST TOOL. Writes a small vault with made-up values and its key file into a folder, so other projects' tests can
 * exercise `pevv-headless` against a real vault file. Not part of the program; never use it for real secrets.
 *
 *   node dist-headless/pevv-fixture.mjs <empty folder>   ->  prints {"vault":"...","keyFile":"...","password":"..."}
 *
 * Contents: environments dev and prod; prod has DATABASE_URL and API_TOKEN, dev has LOG_LEVEL; project:api -> prod;
 * a note "Mail DKIM example.test"; a login "Relay account".
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { newKdf } from '../crypto';
import { emptyEntry, type EntryData } from '../model';
import { addUsbKey, createVault, decryptAll, putEntry } from '../vault';

export const FIXTURE = {
  password: 'fixture-password-not-a-secret',
  values: { DATABASE_URL: 'postgres://fixture-user:fixture-pass@db.test/app', API_TOKEN: 'fixture-token-1', LOG_LEVEL: 'debug' },
};

const dir = process.argv[2];
if (!dir) { process.stderr.write('usage: pevv-fixture <empty folder>\n'); process.exit(2); }
fs.mkdirSync(dir, { recursive: true });
const created = await createVault(FIXTURE.password, await newKdf('standard', true));
let file = created.file;
const session = created.session;
let { meta } = await decryptAll(file, session);
meta = { ...meta, environments: ['dev', 'prod'], activeEnv: 'dev', projectEnv: { 'project:api': 'prod' } };
const add = async (d: EntryData) => { const o = await putEntry(file, session, meta, null, d); file = o.file; meta = o.meta; };
const env = (e: string, name: keyof typeof FIXTURE.values): EntryData => ({ ...emptyEntry('env'), title: name, name, value: FIXTURE.values[name], env: e });
await add(env('prod', 'DATABASE_URL'));
await add(env('prod', 'API_TOKEN'));
await add(env('dev', 'LOG_LEVEL'));
await add({ ...emptyEntry('note'), title: 'Mail DKIM example.test', notes: '-----BEGIN FIXTURE KEY-----\nabc\n-----END FIXTURE KEY-----' });
await add({ ...emptyEntry('login'), title: 'Relay account', username: 'relay', password: 'fixture-relay-pass' });
const k = await addUsbKey(file, session, meta, 'fixture', 'unlock');
const vault = path.join(dir, 'fixture.pevv.json'), keyFile = path.join(dir, 'fixture.pevvkey');
fs.writeFileSync(vault, `${JSON.stringify(k.file)}\n`, { mode: 0o600, flag: 'wx' });
fs.writeFileSync(keyFile, k.text, { mode: 0o600, flag: 'wx' });
process.stdout.write(`${JSON.stringify({ vault, keyFile, password: FIXTURE.password })}\n`);
