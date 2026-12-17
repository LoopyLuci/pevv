/** Organisations: members, roles and teams. */
import { useCallback, useEffect, useState } from 'react';
import { usePT, type PKey } from '../../i18n';
import { btn, btnDanger, input, label } from '../../ui/styles';
import { Card } from './Account';
import { Alert, api, Field, Form, Note, useAction } from './kit';

type Org = Awaited<ReturnType<typeof api.org>>;
type Role = 'owner' | 'admin' | 'member';
const ROLE: Record<Role, PKey> = { owner: 'idOwner', admin: 'idAdminRole', member: 'idMember' };

function One({ name }: { name: string }) {
  const { t } = usePT();
  const { busy, error, run } = useAction();
  const [org, setOrg] = useState<Org | null>(null);
  const [user, setUser] = useState('');
  const [role, setRole] = useState<Role>('member');
  const [team, setTeam] = useState('');
  const [memberOf, setMemberOf] = useState<Record<string, string>>({});
  const load = useCallback(async () => setOrg(await api.org(name)), [name]);
  useEffect(() => { void load().catch(() => undefined); }, [load]);
  if (!org) return null;
  const manages = org.role !== 'member';
  const act = (f: () => Promise<unknown>) => void run(async () => { await f(); await load(); });
  return (
    <Card title={org.name} testId={`id-org-${org.name}`}>
      <h3 className="text-xs font-semibold">{t('idMembers')}</h3>
      <ul>
        {org.members.map((m) => (
          <li key={m.name} className="flex items-center justify-between gap-2 py-1 text-xs">
            <span>{m.name} · {t(ROLE[m.role])}</span>
            {manages && <button type="button" className={btnDanger} disabled={busy} onClick={() => act(() => api.setOrgMember(org.name, m.name, ''))}>{t('idRemove')}</button>}
          </li>
        ))}
      </ul>
      {manages && (
        <Form onSubmit={() => act(async () => { await api.setOrgMember(org.name, user.trim(), role); setUser(''); })}>
          <Field name={t('idUser')} value={user} onChange={setUser} />
          <label className={label}>{t('idRole')}
            <select className={input} value={role} onChange={(e) => setRole(e.target.value as Role)}>
              {(Object.keys(ROLE) as Role[]).map((r) => <option key={r} value={r}>{t(ROLE[r])}</option>)}
            </select>
          </label>
          <button type="submit" className={`${btn} self-start`} disabled={busy || !user.trim()}>{t('idAdd')}</button>
        </Form>
      )}
      <h3 className="mt-2 text-xs font-semibold">{t('idTeams')}</h3>
      {org.teams.map((x) => (
        <div key={x.name} className="flex flex-col gap-1 border-t border-space-border/50 py-1 text-xs">
          <div className="flex items-center justify-between gap-2"><span>{x.name}</span>
            {manages && <button type="button" className={btnDanger} disabled={busy} onClick={() => act(() => api.setTeam(org.name, x.name, true))}>{t('idRemove')}</button>}
          </div>
          <div className="flex flex-wrap gap-1">
            {x.members.map((m) => <button key={m} type="button" className={btn} disabled={busy || !manages} onClick={() => act(() => api.setTeamMember(org.name, x.name, m, false))}>{m}{manages ? ' ×' : ''}</button>)}
          </div>
          {manages && (
            <Form onSubmit={() => act(async () => { await api.setTeamMember(org.name, x.name, (memberOf[x.name] ?? '').trim(), true); setMemberOf({ ...memberOf, [x.name]: '' }); })}>
              <Field name={t('idUser')} value={memberOf[x.name] ?? ''} onChange={(v) => setMemberOf({ ...memberOf, [x.name]: v })} />
              <button type="submit" className={`${btn} self-start`} disabled={busy || !memberOf[x.name]?.trim()}>{t('idAdd')}</button>
            </Form>
          )}
        </div>
      ))}
      {manages && (
        <Form onSubmit={() => act(async () => { await api.setTeam(org.name, team.trim()); setTeam(''); })}>
          <Field name={t('idTeam')} value={team} onChange={setTeam} />
          <button type="submit" className={`${btn} self-start`} disabled={busy || !team.trim()}>{t('idAdd')}</button>
        </Form>
      )}
      <Alert text={error} />
    </Card>
  );
}

export function Orgs() {
  const { t } = usePT();
  const { busy, error, run } = useAction();
  const [orgs, setOrgs] = useState<{ name: string }[] | null>(null);
  const [name, setName] = useState('');
  const load = useCallback(async () => setOrgs((await api.orgs()).orgs), []);
  useEffect(() => { void load().catch(() => undefined); }, [load]);
  return (
    <>
      <Card title={t('idNewOrg')}>
        <Form onSubmit={() => void run(async () => { await api.createOrg(name.trim()); setName(''); await load(); })}>
          <Field name={t('idName')} value={name} onChange={setName} testId="id-org-name" />
          <button type="submit" className={`${btn} self-start`} disabled={busy || !name.trim()} data-testid="id-org-create">{t('idMake')}</button>
        </Form>
        <Alert text={error} />
      </Card>
      {orgs && !orgs.length && <Note>{t('idNoOrgs')}</Note>}
      {orgs?.map((o) => <One key={o.name} name={o.name} />)}
    </>
  );
}
