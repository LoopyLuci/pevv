/** Administration: users, invitations, the services and applications that accept sign-ins, machines, audit. */
import { useCallback, useEffect, useState } from 'react';
import { usePT } from '../../i18n';
import { btn, btnDanger, input, label } from '../../ui/styles';
import { Card, when } from './Account';
import { Alert, api, Field, Form, Note, Once, useAction } from './kit';

/** A list from the server and a way to read it again. */
function useList<T>(f: () => Promise<T>): [T | null, () => Promise<void>] {
  const [data, setData] = useState<T | null>(null);
  const load = useCallback(async () => setData(await f()), [f]);
  useEffect(() => { void load().catch(() => undefined); }, [load]);
  return [data, load];
}

const words = (s: string) => s.split(/\s+/).filter(Boolean);
const Check = ({ text, on, set }: { text: string; on: boolean; set: (v: boolean) => void }) => (
  <label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={on} onChange={(e) => set(e.target.checked)} />{text}</label>
);
const Item = ({ children }: { children: React.ReactNode }) => <li className="flex flex-wrap items-center justify-between gap-2 border-t border-space-border/50 py-1 text-xs first:border-t-0">{children}</li>;

function Users() {
  const { t } = usePT();
  const { busy, error, run } = useAction();
  const [data, load] = useList(useCallback(() => api.admin.users(), []));
  const [link, setLink] = useState('');
  const [note, setNote] = useState('');
  const [email, setEmail] = useState('');
  const [asAdmin, setAsAdmin] = useState(false);
  const act = (f: () => Promise<unknown>) => void run(async () => { setLink(''); setNote(''); await f(); await load(); });
  const handed = (r: { mailed: boolean; link?: string }) => { if (r.link) setLink(r.link); else setNote(t('idMailed')); };
  return (
    <Card title={t('idUsers')} testId="id-admin-users">
      <ul>
        {data?.users.map((u) => (
          <Item key={u.id}>
            <span>{u.name}{u.email ? ` · ${u.email}` : ''}{u.role === 'admin' ? ` · ${t('idAdminRole')}` : ''}{u.disabled ? ` · ${t('idDisabled')}` : ''}</span>
            <span className="flex flex-wrap gap-1">
              <button type="button" className={btn} disabled={busy} onClick={() => act(() => api.admin.setRole(u.name, u.role === 'admin' ? 'user' : 'admin'))}>{u.role === 'admin' ? t('idMakeUser') : t('idMakeAdmin')}</button>
              <button type="button" className={btn} disabled={busy} onClick={() => act(async () => handed(await api.admin.reset(u.name, false)))}>{t('idReset')}</button>
              <button type="button" className={btnDanger} disabled={busy} onClick={() => act(async () => handed(await api.admin.reset(u.name, true)))}>{t('idResetAll')}</button>
              <button type="button" className={btnDanger} disabled={busy} onClick={() => act(() => api.admin.setDisabled(u.name, !u.disabled))}>{u.disabled ? t('idEnable') : t('idDisable')}</button>
            </span>
          </Item>
        ))}
      </ul>
      {link && <Once title={t('idGiveLink')} value={link} testId="id-admin-link" />}
      {note && <Note>{note}</Note>}
      <Form onSubmit={() => act(async () => { handed(await api.admin.invite({ email: email.trim(), admin: asAdmin })); setEmail(''); })}>
        <Field name={t('idEmailOpt')} type="email" value={email} onChange={setEmail} />
        <Check text={t('idInviteAdmin')} on={asAdmin} set={setAsAdmin} />
        <button type="submit" className={`${btn} self-start`} disabled={busy} data-testid="id-invite">{t('idInvite')}</button>
      </Form>
      <Alert text={error} />
    </Card>
  );
}

function Audiences() {
  const { t } = usePT();
  const { busy, error, run } = useAction();
  const [data, load] = useList(useCallback(() => api.admin.audiences(), []));
  const [id, setId] = useState('');
  const [scopes, setScopes] = useState('repo:read repo:write');
  const [groups, setGroups] = useState(true);
  const [secret, setSecret] = useState('');
  return (
    <Card title={t('idServicesReg')} testId="id-admin-audiences">
      <ul>
        {data?.audiences.map((a) => (
          <Item key={a.id}>
            <span className="break-all">{a.id} · {a.scopes.join(' ')}</span>
            <button type="button" className={btnDanger} disabled={busy} onClick={() => void run(async () => { await api.admin.removeAudience(a.id); await load(); })}>{t('idRemove')}</button>
          </Item>
        ))}
      </ul>
      {secret && <Once title={t('idSecretOnce')} value={secret} testId="id-audience-secret" />}
      <Form onSubmit={() => void run(async () => { setSecret((await api.admin.saveAudience({ id: id.trim(), scopes: words(scopes), groups })).secret ?? ''); setId(''); await load(); })}>
        <Field name={t('idAudienceId')} value={id} onChange={setId} testId="id-audience-id" />
        <Field name={t('idScopeList')} value={scopes} onChange={setScopes} />
        <Check text={t('idGroups')} on={groups} set={setGroups} />
        <button type="submit" className={`${btn} self-start`} disabled={busy || !id.trim()} data-testid="id-audience-save">{t('idSave')}</button>
      </Form>
      <Alert text={error} />
    </Card>
  );
}

function Clients() {
  const { t } = usePT();
  const { busy, error, run } = useAction();
  const [data, load] = useList(useCallback(() => api.admin.clients(), []));
  const [name, setName] = useState('');
  const [redirects, setRedirects] = useState('');
  const [audiences, setAudiences] = useState('');
  const [scopes, setScopes] = useState('openid profile email');
  const [alg, setAlg] = useState<'RS256' | 'ES256' | 'ML-DSA-65'>('RS256');
  const [confidential, setConfidential] = useState(true);
  const [trusted, setTrusted] = useState(false);
  const [made, setMade] = useState('');
  return (
    <Card title={t('idClients')}>
      <ul>
        {data?.clients.map((c) => (
          <Item key={c.id}>
            <span className="break-all">{c.name} · {c.id} · {c.alg}</span>
            <button type="button" className={btnDanger} disabled={busy} onClick={() => void run(async () => { await api.admin.removeClient(c.id); await load(); })}>{t('idRemove')}</button>
          </Item>
        ))}
      </ul>
      {made && <Once title={t('idClientCreated')} value={made} />}
      <Form onSubmit={() => void run(async () => {
        const r = await api.admin.addClient({ name: name.trim(), redirectUris: words(redirects), audiences: words(audiences), scopes: words(scopes), alg, confidential, trusted });
        setMade(r.secret ? `${r.id}\n${r.secret}` : r.id);
        setName('');
        await load();
      })}>
        <Field name={t('idClientName')} value={name} onChange={setName} />
        <Field name={t('idRedirects')} value={redirects} onChange={setRedirects} />
        <Field name={t('idAudienceId')} value={audiences} onChange={setAudiences} />
        <Field name={t('idScopeList')} value={scopes} onChange={setScopes} />
        <label className={label}>{t('idAlg')}
          <select className={input} value={alg} onChange={(e) => setAlg(e.target.value as typeof alg)}>
            {['RS256', 'ES256', 'ML-DSA-65'].map((a) => <option key={a}>{a}</option>)}
          </select>
        </label>
        <Check text={t('idConfidential')} on={confidential} set={setConfidential} />
        <Check text={t('idTrustedApp')} on={trusted} set={setTrusted} />
        <button type="submit" className={`${btn} self-start`} disabled={busy || !name.trim() || !redirects.trim()}>{t('idAdd')}</button>
      </Form>
      <Alert text={error} />
    </Card>
  );
}

function Machines() {
  const { t } = usePT();
  const { busy, error, run } = useAction();
  const [data, load] = useList(useCallback(() => api.admin.services(), []));
  const [name, setName] = useState('');
  const [ed, setEd] = useState('');
  const [ml, setMl] = useState('');
  const [grants, setGrants] = useState('');
  const parsed = () => Object.fromEntries(grants.split('\n').map(words).filter((w) => w.length > 1).map(([a, ...s]) => [a!, s]));
  return (
    <Card title={t('idMachines')}>
      <ul>
        {data?.services.map((s) => (
          <Item key={s.id}>
            <span className="break-all">{s.name} · {s.id} · {Object.keys(s.grants).join(' ')}</span>
            <button type="button" className={btnDanger} disabled={busy} onClick={() => void run(async () => { await api.admin.removeService(s.id); await load(); })}>{t('idRemove')}</button>
          </Item>
        ))}
      </ul>
      <Form onSubmit={() => void run(async () => { await api.admin.addService({ name: name.trim(), ed25519: ed.trim(), mldsa65: ml.trim(), grants: parsed() }); setName(''); setEd(''); setMl(''); await load(); })}>
        <Field name={t('idName')} value={name} onChange={setName} />
        <Field name={t('idPublicEd')} value={ed} onChange={setEd} />
        <Field name={t('idPublicMl')} value={ml} onChange={setMl} />
        <label className={label}>{t('idGrants')}<textarea className={`${input} h-20`} value={grants} onChange={(e) => setGrants(e.target.value)} spellCheck={false} /></label>
        <button type="submit" className={`${btn} self-start`} disabled={busy || !name.trim() || !ed || !ml || !grants}>{t('idAdd')}</button>
      </Form>
      <Alert text={error} />
    </Card>
  );
}

function Audit() {
  const { t, locale } = usePT();
  const [data] = useList(useCallback(() => api.admin.audit(), []));
  return (
    <Card title={t('idAudit')}>
      <ul className="max-h-72 overflow-y-auto">
        {data?.events.map((e) => <Item key={e.id}><span className="break-all">{when(e.ts, locale)} · {e.actor} · {e.action}{e.target ? ` · ${e.target}` : ''} · {e.ip}</span></Item>)}
      </ul>
    </Card>
  );
}

export function Admin() {
  return (
    <>
      <Users />
      <Audiences />
      <Clients />
      <Machines />
      <Audit />
    </>
  );
}
