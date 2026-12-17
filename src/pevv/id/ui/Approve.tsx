/** Approving a device, and allowing an application to sign you in. */
import { useEffect, useState } from 'react';
import { usePT } from '../../i18n';
import { btn, btnDanger, btnPrimary } from '../../ui/styles';
import { Card } from './Account';
import { Alert, api, Field, Form, Note, useAction } from './kit';

type Pending = Awaited<ReturnType<typeof api.pendingDevice>>;

export function Device() {
  const { t } = usePT();
  const { busy, error, run } = useAction();
  const [request] = useState(() => new URLSearchParams(location.search).get('request') ?? '');
  const [code, setCode] = useState('');
  const [pending, setPending] = useState<Pending | null>(null);
  const [outcome, setOutcome] = useState('');
  const which = request ? { request } : { userCode: code.trim() };

  useEffect(() => {
    if (request) void run(async () => setPending(await api.pendingDevice({ request })));
  }, [request, run]);

  const answer = (approve: boolean) => void run(async () => {
    const r = await api.approveDevice({ ...which, approve });
    setOutcome(approve ? t('idApproved') : t('idDenied'));
    // The waiting program listens on this machine; this hands it the code only this browser was given.
    if (r.redirect) location.assign(r.redirect);
  });

  return (
    <Card title={t('idDeviceTitle')} testId="id-device">
      {outcome ? <Note>{outcome}</Note> : pending ? (
        <>
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
            <dt className="text-ink-muted">{t('idDeviceName')}</dt><dd>{pending.name}</dd>
            <dt className="text-ink-muted">{t('idAudience')}</dt><dd className="break-all">{pending.audience}</dd>
            <dt className="text-ink-muted">{t('idScopes')}</dt><dd>{pending.scopes.join(' ')}</dd>
            <dt className="text-ink-muted">{t('idFingerprint')}</dt><dd className="break-all font-mono">{pending.fingerprint}</dd>
            <dt className="text-ink-muted">{t('idFrom')}</dt><dd>{pending.ip} · {t('idAge', { n: pending.ageSeconds })}</dd>
          </dl>
          <p className="text-xs text-accent-gold">{t('idDeviceWarn')}</p>
          <div className="flex gap-2">
            <button type="button" className={btnPrimary} disabled={busy} data-testid="id-device-approve" onClick={() => answer(true)}>{t('idApprove')}</button>
            <button type="button" className={btnDanger} disabled={busy} onClick={() => answer(false)}>{t('idDeny')}</button>
          </div>
        </>
      ) : !request && (
        <Form onSubmit={() => void run(async () => setPending(await api.pendingDevice(which)))}>
          <Field name={t('idTypeCode')} value={code} onChange={setCode} autoComplete="off" testId="id-device-code" autoFocus />
          <button type="submit" className={`${btn} self-start`} disabled={busy || !code.trim()} data-testid="id-device-show">{t('idShow')}</button>
        </Form>
      )}
      <Alert text={error} />
    </Card>
  );
}

type Info = Awaited<ReturnType<typeof api.authorizeInfo>>;

export function Authorize() {
  const { t } = usePT();
  const { busy, error, run } = useAction();
  const [params] = useState(() => Object.fromEntries(new URLSearchParams(location.search)));
  const [info, setInfo] = useState<Info | null>(null);

  useEffect(() => {
    void run(async () => {
      const r = await api.authorizeInfo(params);
      if (r.redirect) location.assign(r.redirect);
      else if (!r.consentNeeded) location.assign((await api.authorizeDecide(params, true)).redirect);
      else setInfo(r);
    });
  }, [params, run]);

  const decide = (allow: boolean) => void run(async () => location.assign((await api.authorizeDecide(params, allow)).redirect));
  return (
    <Card title={t('idSignIn')} testId="id-authorize">
      {info?.client && (
        <>
          <h2 className="text-sm font-semibold">{t('idConsentTitle', { app: info.client.name })}</h2>
          <Note>{t('idConsentBody')}</Note>
          <ul className="list-disc pl-5 text-xs">{info.scopes?.map((s) => <li key={s}>{s}</li>)}</ul>
          {info.resource && <p className="break-all text-xs text-ink-muted">{info.resource}</p>}
          <div className="flex gap-2">
            <button type="button" className={btnPrimary} disabled={busy} data-testid="id-allow" onClick={() => decide(true)}>{t('idAllow')}</button>
            <button type="button" className={btn} disabled={busy} onClick={() => decide(false)}>{t('idDeny')}</button>
          </div>
        </>
      )}
      <Alert text={error} />
    </Card>
  );
}
