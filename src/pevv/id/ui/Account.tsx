/** The signed-in person's own account: profile, second factors, sessions, devices, tokens, applications, activity. */
import { useCallback, useEffect, useState } from 'react';
import { usePT } from '../../i18n';
import { btn, btnDanger, btnPrimary, input, label } from '../../ui/styles';
import type { PublicAccount } from '../client/account';
import { Alert, api, Field, Form, go, makeKey, Note, Once, Qr, useAction } from './kit';
import { acceptable, NewPassword } from './SignIn';

type Data<T extends () => Promise<unknown>> = Awaited<ReturnType<T>> | null;

/** Load once and on demand. */
function useData<T>(f: () => Promise<T>): [T | null, () => Promise<void>] {
  const [data, setData] = useState<T | null>(null);
  const load = useCallback(async () => { try { setData(await f()); } catch { /* the action that follows will say why */ } }, [f]);
  useEffect(() => { void load(); }, [load]);
  return [data, load];
}

export function Card({ title, children, testId }: { title: string; children: React.ReactNode; testId?: string }) {
  return (
    <section className="flex flex-col gap-2 rounded-lg border border-space-border/70 bg-space-deep/50 p-3" data-testid={testId}>
      <h2 className="font-mono text-[0.68rem] uppercase tracking-wider text-cyan-200/80">{title}</h2>
      {children}
    </section>
  );
}

export const when = (seconds: number, locale: string) => new Date(seconds * 1000).toLocaleString(locale, { dateStyle: 'medium', timeStyle: 'short' });
const Row = ({ children }: { children: React.ReactNode }) => <li className="flex flex-wrap items-center justify-between gap-2 border-t border-space-border/50 py-1 text-xs first:border-t-0">{children}</li>;

/** Recovery codes: shown once, to be saved. */
function Codes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const { t } = usePT();
  const save = () => {
    const url = URL.createObjectURL(new Blob([`${codes.join('\n')}\n`], { type: 'text/plain' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = 'pevv-id-recovery-codes.txt';
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };
  return (
    <Card title={t('idCodesTitle')} testId="id-codes">
      <Note>{t('idCodesBody')}</Note>
      <pre className="select-all text-xs text-ink-primary">{codes.join('\n')}</pre>
      <div className="flex gap-2">
        <button type="button" className={btn} onClick={save}>{t('idDownload')}</button>
        <button type="button" className={btnPrimary} data-testid="id-codes-done" onClick={onDone}>{t('idDone')}</button>
      </div>
    </Card>
  );
}

function Factors() {
  const { t, locale } = usePT();
  const { busy, error, run } = useAction();
  const [factors, reload] = useData(useCallback(() => api.factors(), []));
  const [totp, setTotp] = useState<{ secret: string; uri: string } | null>(null);
  const [code, setCode] = useState('');
  const [keyName, setKeyName] = useState('');
  const [codes, setCodes] = useState<string[] | null>(null);
  const changed = async (recoveryCodes?: string[]) => {
    if (recoveryCodes) setCodes(recoveryCodes);
    await reload();
  };
  if (!factors) return null;
  return (
    <>
      {codes && <Codes codes={codes} onDone={() => setCodes(null)} />}
      <Card title={t('idFactors')} testId="id-factors">
        {!factors.totp && !factors.passkeys && <p className="text-xs text-accent-gold">{t('idNoFactor')}</p>}
        <h3 className="text-xs font-semibold">{t('idTotp')}</h3>
        {factors.totp ? (
          <div className="flex items-center gap-2"><Note>{t('idTotpOn')}</Note>
            <button type="button" className={btnDanger} disabled={busy} data-testid="id-totp-remove" onClick={() => void run(async () => { await api.totpRemove(); await changed(); })}>{t('idRemove')}</button>
          </div>
        ) : totp ? (
          <Form onSubmit={() => void run(async () => { const r = await api.totpConfirm(code.replace(/\s/g, '')); setTotp(null); setCode(''); await changed(r.recoveryCodes); })}>
            <Note>{t('idTotpScan')}</Note>
            <Qr text={totp.uri} />
            <code className="break-all text-xs" data-testid="id-totp-secret">{totp.secret}</code>
            <Field name={t('idCode')} value={code} onChange={setCode} autoComplete="one-time-code" testId="id-totp-code" autoFocus />
            <button type="submit" className={btnPrimary} disabled={busy || !code} data-testid="id-totp-confirm">{t('idConfirm')}</button>
          </Form>
        ) : (
          <button type="button" className={`${btn} self-start`} disabled={busy} data-testid="id-totp-begin" onClick={() => void run(async () => setTotp(await api.totpBegin()))}>{t('idTotpSetup')}</button>
        )}

        <h3 className="mt-2 text-xs font-semibold">{t('idKeys')}</h3>
        <ul>
          {factors.keys.map((k) => (
            <Row key={k.id}>
              <span>{k.name}{k.synced ? ` · ${t('idSynced')}` : ''}{k.lastUsed ? ` · ${t('idLastUsed', { d: when(k.lastUsed, locale) })}` : ''}</span>
              <button type="button" className={btnDanger} disabled={busy} onClick={() => void run(async () => { await api.removeSecurityKey(k.id); await changed(); })}>{t('idRemove')}</button>
            </Row>
          ))}
        </ul>
        <Form onSubmit={() => void run(async () => { const r = await api.addSecurityKey(keyName.trim(), makeKey); setKeyName(''); await changed(r.recoveryCodes); })}>
          <Field name={t('idKeyName')} value={keyName} onChange={setKeyName} testId="id-key-name" />
          <button type="submit" className={`${btn} self-start`} disabled={busy || !keyName.trim()} data-testid="id-key-add">{t('idAddKey')}</button>
        </Form>

        {(factors.totp || factors.passkeys > 0) && (
          <div className="flex flex-wrap items-center gap-2">
            <Note>{t('idCodesLeft', { n: factors.recoveryLeft })}</Note>
            <button type="button" className={btn} disabled={busy} onClick={() => void run(async () => setCodes((await api.regenerateRecoveryCodes()).recoveryCodes))}>{t('idNewCodes')}</button>
          </div>
        )}
        <Alert text={error} />
      </Card>
    </>
  );
}

function Profile({ account }: { account: PublicAccount }) {
  const { t } = usePT();
  const { busy, error, run } = useAction();
  const [displayName, setDisplayName] = useState(account.displayName);
  const [email, setEmail] = useState(account.email);
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [devices, setDevices] = useState(false);
  const [note, setNote] = useState('');
  return (
    <Card title={t('idProfile')} testId="id-profile">
      <p className="text-sm" data-testid="id-account-name">{account.name}</p>
      <Form onSubmit={() => void run(async () => { await api.setDisplayName(displayName); setNote(t('idSaved')); })}>
        <Field name={t('idDisplayName')} value={displayName} onChange={setDisplayName} autoComplete="name" />
        <button type="submit" className={`${btn} self-start`} disabled={busy}>{t('idSave')}</button>
      </Form>
      <Form onSubmit={() => void run(async () => { const r = await api.setEmail(email.trim()); setNote(r.verifyEmail ? t('idCheckMail') : t('idSaved')); })}>
        <Field name={t('idEmail')} type="email" value={email} onChange={setEmail} autoComplete="email" />
        <button type="submit" className={`${btn} self-start`} disabled={busy || !email || email === account.email}>{t('idChangeEmail')}</button>
      </Form>
      <Form testId="id-change-password" onSubmit={() => void run(async () => { await api.changePassword(password, devices); setPassword(''); setRepeat(''); setNote(t('idSaved')); })}>
        <NewPassword value={password} repeat={repeat} onValue={setPassword} onRepeat={setRepeat} />
        <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={devices} onChange={(e) => setDevices(e.target.checked)} />{t('idSignOutDevices')}</label>
        <button type="submit" className={`${btn} self-start`} disabled={busy || !acceptable(password, repeat)}>{t('idChangePw')}</button>
      </Form>
      {note && <Note>{note}</Note>}
      <Alert text={error} />
    </Card>
  );
}

function SessionsAndDevices() {
  const { t, locale } = usePT();
  const { busy, error, run } = useAction();
  const [sessions, reloadSessions] = useData(useCallback(() => api.sessions(), []));
  const [devices, reloadDevices] = useData(useCallback(() => api.devices(), []));
  const [apps, reloadApps] = useData(useCallback(() => api.consents(), []));
  return (
    <>
      <Card title={t('idSessions')} testId="id-sessions">
        <ul>
          {sessions?.sessions.map((s) => (
            <Row key={s.id}>
              <span className="min-w-0 break-words">{when(s.created, locale)} · {s.ip} · {s.current ? t('idThisOne') : s.agent.slice(0, 80)}</span>
              {!s.current && <button type="button" className={btn} disabled={busy} onClick={() => void run(async () => { await api.revokeSession(s.id); await reloadSessions(); })}>{t('idEnd')}</button>}
            </Row>
          ))}
        </ul>
      </Card>
      <Card title={t('idDevices')} testId="id-devices">
        {devices && !devices.devices.length && <Note>{t('idNoDevices')}</Note>}
        <ul>
          {devices?.devices.map((d) => (
            <Row key={d.id}>
              <span className="min-w-0 break-words">{d.name} · {d.audience} · {d.scopes.join(' ')} · {t('idLastUsed', { d: when(d.last_used, locale) })}</span>
              <button type="button" className={btnDanger} disabled={busy} onClick={() => void run(async () => { await api.revokeDevice(d.id); await reloadDevices(); })}>{t('idRevoke')}</button>
            </Row>
          ))}
        </ul>
      </Card>
      {!!apps?.apps.length && (
        <Card title={t('idApps')}>
          <ul>
            {apps.apps.map((a) => (
              <Row key={a.clientId}>
                <span>{a.name} · {a.scopes}</span>
                <button type="button" className={btnDanger} disabled={busy} onClick={() => void run(async () => { await api.revokeConsent(a.clientId); await reloadApps(); })}>{t('idRevoke')}</button>
              </Row>
            ))}
          </ul>
        </Card>
      )}
      <Alert text={error} />
    </>
  );
}

function Tokens() {
  const { t, locale } = usePT();
  const { busy, error, run } = useAction();
  const [data, reload] = useData(useCallback(() => api.apiTokens(), []));
  const [name, setName] = useState('');
  const [audience, setAudience] = useState('');
  const [scopes, setScopes] = useState<string[]>([]);
  const [days, setDays] = useState('90');
  const [token, setToken] = useState('');
  const d: Data<typeof api.apiTokens> = data;
  const known = d?.audiences.find((a) => a.id === (audience || d.audiences[0]?.id));
  return (
    <Card title={t('idTokens')} testId="id-tokens">
      <ul>
        {d?.tokens.map((x) => (
          <Row key={x.id}>
            <span className="min-w-0 break-words">{x.name} · {x.audience} · {x.scopes.join(' ')} · {when(x.expires, locale)}</span>
            <button type="button" className={btnDanger} disabled={busy} onClick={() => void run(async () => { await api.revokeApiToken(x.id); await reload(); })}>{t('idRevoke')}</button>
          </Row>
        ))}
      </ul>
      {token && <Once title={t('idTokenOnce')} value={token} testId="id-new-token" />}
      {d && !d.audiences.length ? <Note>{t('idNoAudience')}</Note> : known && (
        <Form onSubmit={() => void run(async () => { setToken((await api.createApiToken({ name: name.trim(), audience: known.id, scopes, days: Number(days) })).token); setName(''); await reload(); })}>
          <Field name={t('idTokenName')} value={name} onChange={setName} testId="id-token-name" />
          <label className={label}>{t('idAudience')}
            <select className={input} value={known.id} onChange={(e) => { setAudience(e.target.value); setScopes([]); }}>
              {d!.audiences.map((a) => <option key={a.id} value={a.id}>{a.id}</option>)}
            </select>
          </label>
          <fieldset className="flex flex-wrap gap-3 text-xs"><legend className="text-ink-secondary">{t('idScopes')}</legend>
            {known.scopes.map((s) => (
              <label key={s} className="flex items-center gap-1">
                <input type="checkbox" checked={scopes.includes(s)} data-testid={`id-scope-${s}`} onChange={(e) => setScopes(e.target.checked ? [...scopes, s] : scopes.filter((x) => x !== s))} />{s}
              </label>
            ))}
          </fieldset>
          <Field name={t('idDays')} type="number" value={days} onChange={setDays} />
          <button type="submit" className={`${btn} self-start`} disabled={busy || !name.trim() || !scopes.length} data-testid="id-token-make">{t('idMake')}</button>
        </Form>
      )}
      <Alert text={error} />
    </Card>
  );
}

function Activity({ account }: { account: PublicAccount }) {
  const { t, locale } = usePT();
  const { busy, error, run } = useAction();
  const [data] = useData(useCallback(() => api.activity(), []));
  const [name, setName] = useState('');
  return (
    <>
      <Card title={t('idActivity')}>
        <ul className="max-h-56 overflow-y-auto">
          {data?.events.map((e, i) => <Row key={i}><span>{when(e.ts, locale)} · {e.action}{e.target ? ` · ${e.target}` : ''}{e.ip ? ` · ${e.ip}` : ''}</span></Row>)}
        </ul>
      </Card>
      <Card title={t('idDelete')}>
        <Note>{t('idDeleteBody')}</Note>
        <Form onSubmit={() => void run(async () => { await api.deleteAccount(); go('/login'); location.reload(); })}>
          <Field name={t('idDeleteConfirm')} value={name} onChange={setName} autoComplete="off" />
          <button type="submit" className={`${btnDanger} self-start`} disabled={busy || name !== account.name}>{t('idDelete')}</button>
        </Form>
        <Alert text={error} />
      </Card>
    </>
  );
}

export function Account({ account }: { account: PublicAccount }) {
  return (
    <>
      <Profile account={account} />
      <Factors />
      <SessionsAndDevices />
      <Tokens />
      <Activity account={account} />
    </>
  );
}
