/**
 * A scoped service vault: a new, separate vault file that holds a copy of only the environments and items one machine
 * or service needs, and that opens only with its own key file (a `usb-key` slot, an existing slot type, so every PEVV
 * client can open it). It has no password slot, so nobody can unlock it from memory, and the master vault's key and
 * password are not in it. Losing the machine loses that scope, not the vault.
 *
 * It is a copy: later changes in the master vault do not reach it until it is provisioned again (run `provision` to a
 * new file, swap, delete the old one). Honest limit: the key file opens the whole service vault, and a stolen key file
 * plus the service vault is a full compromise of that scope.
 */
import { newKdf } from '../crypto';
import { randomBytes, b64 } from '../bytes';
import { type EntryData, type VaultFile } from '../model';
import { type Decrypted, addUsbKey, createVault, endSession, putEntry, readMeta, saveMeta } from '../vault';
import { HeadlessError } from './core';

export interface Scope { envs: string[]; items: string[]; name: string }

export async function provision(master: Decrypted, scope: Scope): Promise<{ file: VaultFile; keyText: string; copied: number }> {
  const envs = [...new Set(scope.envs)];
  if (!envs.length && !scope.items.length) throw new HeadlessError('bad-request', 'name at least one environment or item');
  for (const e of envs) if (!master.meta.environments.includes(e)) throw new HeadlessError('not-found', 'no such environment');
  const wanted = master.entries.filter((e) => e.type !== 'passkey' && (e.type === 'env' ? envs.includes(e.env ?? 'dev') : scope.items.includes(e.title)));
  for (const t of scope.items) if (!wanted.some((e) => e.type !== 'env' && e.title === t)) throw new HeadlessError('not-found', 'no such item');

  // The password slot is removed below; the password is random, never shown and never kept.
  const { file: f0, session } = await createVault(b64(randomBytes(32)), await newKdf('standard', true));
  try {
    let file = f0;
    let meta = { ...(await readMeta(f0, session)), environments: envs.length ? envs : ['dev'], activeEnv: envs[0] ?? 'dev' };
    for (const e of wanted) {
      const { id: _i, ver: _v, ...data } = e;
      const out = await putEntry(file, session, meta, null, data as EntryData);
      file = out.file; meta = out.meta;
    }
    file = await saveMeta(file, session, meta);
    const added = await addUsbKey(file, session, meta, scope.name, 'unlock');
    file = { ...added.file, slots: added.file.slots.filter((s) => s.type !== 'password') };
    return { file, keyText: added.text, copied: wanted.length };
  } finally {
    endSession(session);
  }
}
