/** `pevv-id`: the command line. Built to one file by `scripts/build-id.mjs`. */
import * as fs from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ready } from '@serenity-kit/opaque';
import { trustedKeys } from '../shared/keyset';
import { App } from './app';
import * as audit from './audit';
import { checkIssuer, defaultConfig, type Config } from './config';
import { Db } from './db';
import { loadKeys, newKeyFile, saveKeys } from './keys';
import { adminReset, createInvite } from './routes/admin';
import { listen } from './server';
import { nodeSuite } from './suite';

const USAGE = `pevv-id: the PEVV identity server (docs/IDENTITY.md).

  pevv-id init        --data DIR --issuer https://id.example.com
  pevv-id serve       --data DIR [--listen HOST:PORT] [--tls-cert FILE --tls-key FILE] [--behind-proxy] [--trusted-proxy IP]
                      [--allow-classical-tls] [--ui DIR]
  pevv-id invite      --data DIR [--admin] [--email ADDRESS] [--days N]
  pevv-id fingerprint --data DIR                    the value resource servers and Git clients pin
  pevv-id keys rotate --data DIR                    (then restart the server)
  pevv-id audit head   --data DIR                   print the signed head of the audit log
  pevv-id audit verify --data DIR [--head FILE]
  pevv-id admin reset  --data DIR --user NAME [--remove-factors]
  pevv-id backup       --data DIR --out FILE        the database only; copy keys.json separately

--data may be given as PEVV_ID_DATA. SMTP settings: config.json, with the URL in PEVV_ID_SMTP_URL.`;

class Usage extends Error {}

const BOOL = new Set(['admin', 'behind-proxy', 'allow-classical-tls', 'remove-factors', 'help']);
const VALUE = new Set(['data', 'issuer', 'listen', 'tls-cert', 'tls-key', 'trusted-proxy', 'ui', 'email', 'days', 'head', 'user', 'out']);

function parse(argv: string[]) {
  const words: string[] = [], one = new Map<string, string>(), flags = new Set<string>();
  for (let i = 0; i < argv.length; i++) {
    const t = argv[i]!;
    if (!t.startsWith('--')) { words.push(t); continue; }
    const k = t.slice(2);
    if (BOOL.has(k)) flags.add(k);
    else if (VALUE.has(k)) {
      const v = argv[++i];
      if (v === undefined) throw new Usage(`--${k} needs a value`);
      one.set(k, v);
    } else throw new Usage(`unknown option ${t}`);
  }
  return { words, one, flags };
}

function paths(data: string) {
  return { keys: join(data, 'keys.json'), config: join(data, 'config.json'), db: join(data, 'id.sqlite') };
}

function open(data: string, overrides: Partial<Config> = {}): App {
  const p = paths(data);
  if (!fs.existsSync(p.keys)) throw new Usage(`no key file in ${data}; run "pevv-id init" first`);
  const saved = JSON.parse(fs.readFileSync(p.config, 'utf8')) as Partial<Config> & { issuer: string };
  const config: Config = { ...defaultConfig(saved.issuer), ...saved, ...overrides };
  config.issuer = checkIssuer(config.issuer);
  if (config.mail.transport === 'file') config.mail = { ...config.mail, dir: resolve(data, config.mail.dir ?? 'mail') };
  return new App({ db: new Db(p.db), keys: loadKeys(p.keys), config });
}

export async function main(argv: string[]): Promise<number> {
  const a = parse(argv);
  const [cmd, sub] = a.words;
  if (!cmd || a.flags.has('help')) { console.log(USAGE); return cmd ? 0 : 2; }
  const data = a.one.get('data') ?? process.env.PEVV_ID_DATA;
  if (!data) throw new Usage('--data is required');
  await ready;

  if (cmd === 'init') {
    const issuer = checkIssuer(a.one.get('issuer') ?? '');
    fs.mkdirSync(data, { recursive: true, mode: 0o700 });
    const p = paths(data);
    if (fs.existsSync(p.db)) throw new Usage(`${p.db} exists already`);
    saveKeys(p.keys, newKeyFile(issuer, Math.floor(Date.now() / 1000)), true);
    // Created only if absent, in one step: an existing config (or one made meanwhile) is kept, never overwritten.
    try {
      fs.writeFileSync(p.config, `${JSON.stringify(defaultConfig(issuer), null, 2)}\n`, { mode: 0o600, flag: 'wx' });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e;
    }
    const app = open(data);
    app.audit('system', 'server.init', issuer);
    console.log(`Created ${data}\nServer key fingerprint (pin this): ${app.keys.pin}\nNext: pevv-id invite --data ${data} --admin`);
    app.db.close();
    return 0;
  }

  const overrides: Partial<Config> = {};
  if (a.one.has('listen')) overrides.listen = a.one.get('listen')!;
  if (a.one.has('tls-cert')) overrides.tlsCert = a.one.get('tls-cert')!;
  if (a.one.has('tls-key')) overrides.tlsKey = a.one.get('tls-key')!;
  if (a.flags.has('behind-proxy')) overrides.behindProxy = true;
  if (a.one.has('trusted-proxy')) overrides.trustedProxy = a.one.get('trusted-proxy')!;
  if (a.flags.has('allow-classical-tls')) overrides.allowClassicalTls = true;
  const app = open(data, overrides);

  if (cmd === 'serve') {
    const ui = a.one.get('ui') ?? join(dirname(fileURLToPath(import.meta.url)), 'ui');
    const hasUi = fs.existsSync(join(ui, 'account.html'));
    app.audit('system', 'server.start');
    const running = await listen(app, { uiDir: hasUi ? ui : null });
    console.log(`pevv-id: ${app.config.issuer} on ${running.url}${hasUi ? '' : ' (no account UI found; API only)'}`);
    if (app.config.tlsCert) console.log(`TLS key exchange: ${app.config.allowClassicalTls ? 'hybrid preferred, classical allowed' : 'X25519MLKEM768 only'}`);
    await new Promise<void>((done) => {
      const stop = () => void running.close().then(done);
      process.once('SIGINT', stop);
      process.once('SIGTERM', stop);
    });
    app.db.close();
    return 0;
  }

  try {
    if (cmd === 'invite') {
      const t = createInvite(app, { admin: a.flags.has('admin'), email: a.one.get('email') ?? '', days: Number(a.one.get('days') ?? 7) });
      app.audit('console', 'admin.invite', a.one.get('email') ?? '', '', { admin: a.flags.has('admin') });
      console.log(app.link('/register', t));
    } else if (cmd === 'fingerprint') {
      console.log(app.keys.pin);
    } else if (cmd === 'keys' && sub === 'rotate') {
      const kid = app.keys.rotate(app.config.issuer, app.now());
      saveKeys(paths(data).keys, app.keys.file);
      app.audit('console', 'keys.rotated', kid);
      console.log(`New signing key ${kid}. Restart the server. The fingerprint to pin does not change.`);
    } else if (cmd === 'audit' && sub === 'head') {
      console.log(JSON.stringify(audit.signedHead(app.db, nodeSuite, app.keys.signer, app.now())));
    } else if (cmd === 'audit' && sub === 'verify') {
      const keys = trustedKeys(nodeSuite, app.keys.keySet(app.config.issuer), app.config.issuer, [app.keys.pin]);
      const file = a.one.get('head');
      const problem = audit.verify(app.db, nodeSuite, keys, file ? (JSON.parse(fs.readFileSync(file, 'utf8')) as audit.Head) : undefined);
      console.log(problem ?? 'The audit log is intact.');
      return problem ? 1 : 0;
    } else if (cmd === 'admin' && sub === 'reset') {
      const user = a.one.get('user');
      if (!user) throw new Usage('--user is required');
      const out = adminReset(app, user, a.flags.has('remove-factors'));
      app.audit('console', 'admin.reset', user, '', { removeFactors: a.flags.has('remove-factors') });
      await app.mail?.drain();
      console.log(out.link ?? 'The link was mailed to the user.');
    } else if (cmd === 'backup') {
      const out = a.one.get('out');
      if (!out) throw new Usage('--out is required');
      if (fs.existsSync(out)) throw new Usage(`${out} exists already`);
      app.db.backupTo(out);
      console.log(`Database copied to ${out}. keys.json is not in it: back it up separately.`);
    } else throw new Usage(`unknown command ${a.words.join(' ')}`);
    return 0;
  } finally {
    app.db.close();
  }
}

main(process.argv.slice(2)).then(
  (code) => { process.exitCode = code; },
  (e: unknown) => {
    console.error(`pevv-id: ${e instanceof Error ? e.message : 'failed'}`);
    if (e instanceof Usage) console.error(USAGE);
    process.exitCode = e instanceof Usage ? 2 : 1;
  },
);
