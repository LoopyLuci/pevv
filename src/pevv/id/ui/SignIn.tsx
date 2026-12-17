/** Everything reachable signed out: sign-in, registration, email confirmation, recovery and browser trust. */
import { useEffect, useState } from 'react';
import { strength } from '../../gen';
import { usePT } from '../../i18n';
import { btn, btnPrimary } from '../../ui/styles';
import type { Factors } from '../client/account';
import { Alert, api, Field, Form, go, Note, SecondFactor, signWithKey, useAction, useErrorText, useLinkToken } from './kit';

export const MIN_PASSWORD = 12;

/** Two boxes and why they are not accepted yet. */
function NewPassword({ value, repeat, onValue, onRepeat }: { value: string; repeat: string; onValue: (v: string) => void; onRepeat: (v: string) => void }) {
  const { t } = usePT();
  return (
    <>
      <Field name={t('idNewPassword')} type="password" value={value} onChange={onValue} autoComplete="new-password" testId="id-new-password" />
      <Field name={t('idRepeat')} type="password" value={repeat} onChange={onRepeat} autoComplete="new-password" testId="id-repeat-password" />
      {value && value.length < MIN_PASSWORD && <Note>{t('idPwShort')}</Note>}
      {value.length >= MIN_PASSWORD && strength(value).common && <Note>{t('idPwCommon')}</Note>}
      {repeat && value !== repeat && <Note>{t('idMismatch')}</Note>}
    </>
  );
}
/** The server never sees the password, so this is the only place a rule can apply. */
const acceptable = (p: string, r: string) => p.length >= MIN_PASSWORD && p === r && !strength(p).common;
export { NewPassword, acceptable };

export function Login({ onSignedIn }: { onSignedIn: () => void }) {
  const { t } = usePT();
  const { busy, error, run } = useAction();
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [factors, setFactors] = useState<Factors | null>(null);

  const after = (r: { state: string; factors: Factors }) => {
    setPassword('');
    if (r.state === 'mfa') setFactors(r.factors); else onSignedIn();
  };

  if (factors) {
    return (
      <>
        <h2 className="text-sm font-semibold">{t('idSecondFactor')}</h2>
        <SecondFactor factors={factors} onDone={onSignedIn} />
        <button type="button" className={`${btn} self-start`} onClick={() => void api.logout().finally(() => setFactors(null))}>{t('idBack')}</button>
      </>
    );
  }
  return (
    <>
      <Form testId="id-login" onSubmit={() => void run(async () => after(await api.login(name.trim(), password)))}>
        <Field name={t('idName')} value={name} onChange={setName} autoComplete="username" testId="id-name" autoFocus />
        <Field name={t('idPassword')} type="password" value={password} onChange={setPassword} autoComplete="current-password" testId="id-password" />
        <button type="submit" className={btnPrimary} disabled={busy || !name || !password} data-testid="id-signin">{t('idSignIn')}</button>
      </Form>
      <button type="button" className={btn} disabled={busy} data-testid="id-passkey" onClick={() => void run(async () => after(await api.loginPasskey(signWithKey)))}>{t('idPasskeyIn')}</button>
      <Alert text={error} />
      <Note>{t('idPwNote')}</Note>
      <button type="button" className={`${btn} self-start`} onClick={() => go('/recover')}>{t('idForgot')}</button>
    </>
  );
}

export function Register({ onSignedIn }: { onSignedIn: () => void }) {
  const { t } = usePT();
  const invite = useLinkToken();
  const { busy, error, run } = useAction();
  const [info, setInfo] = useState<{ registration: string; mail: boolean } | null>(null);
  const [name, setName] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [done, setDone] = useState<'' | 'mail' | 'ready'>('');

  useEffect(() => { api.discovery().then(setInfo, () => setInfo({ registration: 'invite', mail: false })); }, []);
  if (!info) return null;
  if (info.registration === 'closed' || (info.registration === 'invite' && !invite)) {
    return <><Note>{t('idNeedInvite')}</Note><button type="button" className={btn} onClick={() => go('/login')}>{t('idSignIn')}</button></>;
  }
  if (done) {
    return (
      <>
        <Note>{done === 'mail' ? t('idCheckMail') : t('idCreated')}</Note>
        <button type="button" className={btnPrimary} data-testid="id-to-login" onClick={() => { go('/login'); onSignedIn(); }}>{t('idSignIn')}</button>
      </>
    );
  }
  return (
    <Form testId="id-register" onSubmit={() => void run(async () => {
      const r = await api.register({ name: name.trim(), password, email: email.trim(), displayName, ...(invite ? { invite } : {}) });
      setPassword('');
      setRepeat('');
      setDone(r.verifyEmail ? 'mail' : 'ready');
    })}>
      <Field name={t('idName')} value={name} onChange={setName} autoComplete="username" testId="id-name" autoFocus />
      <Field name={t('idDisplayName')} value={displayName} onChange={setDisplayName} autoComplete="name" />
      <Field name={info.mail ? t('idEmail') : t('idEmailOpt')} type="email" value={email} onChange={setEmail} autoComplete="email" testId="id-email" />
      <NewPassword value={password} repeat={repeat} onValue={setPassword} onRepeat={setRepeat} />
      <Note>{t('idPwNote')}</Note>
      <button type="submit" className={btnPrimary} disabled={busy || !name || !acceptable(password, repeat)} data-testid="id-create">{t('idCreate')}</button>
      <Alert text={error} />
    </Form>
  );
}

/** A link that does one thing when its button is pressed (not on load: mail scanners open links). */
function LinkAction({ title, body, button, done, act }: { title: string; body?: string; button: string; done: string; act: (token: string) => Promise<unknown> }) {
  const { t } = usePT();
  const token = useLinkToken();
  const { busy, error, run } = useAction();
  const [ok, setOk] = useState(false);
  return (
    <>
      <h2 className="text-sm font-semibold">{title}</h2>
      {!token && <Note>{t('idNoLink')}</Note>}
      {ok ? <Note>{done}</Note> : (
        <>
          {body && <Note>{body}</Note>}
          <button type="button" className={btnPrimary} disabled={busy || !token} data-testid="id-link-action" onClick={() => void run(async () => { await act(token); setOk(true); })}>{button}</button>
        </>
      )}
      <Alert text={error} />
      <button type="button" className={`${btn} self-start`} onClick={() => go('/login')}>{t('idSignIn')}</button>
    </>
  );
}

export function Verify() {
  const { t } = usePT();
  return <LinkAction title={t('idVerifyTitle')} button={t('idConfirm')} done={t('idVerified')} act={(x) => api.verifyEmail(x)} />;
}

export function Trust() {
  const { t } = usePT();
  return <LinkAction title={t('idTrustTitle')} body={t('idTrustBody')} button={t('idTrustTitle')} done={t('idTrusted')} act={(x) => api.acceptDeviceLink(x)} />;
}

export function Recover() {
  const { t } = usePT();
  const { busy, error, run } = useAction();
  const [login, setLogin] = useState('');
  const [sent, setSent] = useState(false);
  return (
    <>
      <h2 className="text-sm font-semibold">{t('idRecoverTitle')}</h2>
      {sent ? <Note>{t('idLinkSent')}</Note> : (
        <Form onSubmit={() => void run(async () => { await api.requestRecovery(login.trim()); setSent(true); })}>
          <Note>{t('idRecoverHint')}</Note>
          <Field name={`${t('idName')} / ${t('idEmail')}`} value={login} onChange={setLogin} autoComplete="username" testId="id-recover-login" autoFocus />
          <button type="submit" className={btnPrimary} disabled={busy || !login}>{t('idSendLink')}</button>
        </Form>
      )}
      <Alert text={error} />
      <button type="button" className={`${btn} self-start`} onClick={() => go('/login')}>{t('idBack')}</button>
    </>
  );
}

export function Reset() {
  const { t } = usePT();
  const token = useLinkToken();
  const describe = useErrorText();
  const { busy, error, run, setError } = useAction();
  const [info, setInfo] = useState<{ name: string; needsFactor: boolean; factors: Factors } | null>(null);
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [code, setCode] = useState('');
  const [recovery, setRecovery] = useState(false);
  const [done, setDone] = useState(false);

  useEffect(() => {
    if (token) api.recoveryInfo(token).then(setInfo, (e: unknown) => setError(describe(e)));
  }, [token, describe, setError]);

  const finish = (proof?: Parameters<typeof api.recover>[2]) => void run(async () => {
    await api.recover(token, password, proof);
    setDone(true);
  });

  if (!token) return <Note>{t('idNoLink')}</Note>;
  if (done) return <><Note>{t('idResetDone')}</Note><button type="button" className={btnPrimary} onClick={() => go('/login')}>{t('idSignIn')}</button></>;
  if (!info) return <Alert text={error} />;
  const ready = acceptable(password, repeat) && !busy;
  return (
    <Form onSubmit={() => finish(!info.needsFactor ? undefined : recovery ? { recoveryCode: code.trim() } : { code: code.replace(/\s/g, '') })}>
      <h2 className="text-sm font-semibold">{t('idResetFor', { name: info.name })}</h2>
      <NewPassword value={password} repeat={repeat} onValue={setPassword} onRepeat={setRepeat} />
      {info.needsFactor && (info.factors.totp || recovery) && (
        <Field name={recovery ? t('idRecoveryCode') : t('idCode')} value={code} onChange={setCode} autoComplete="off" testId="id-reset-code" />
      )}
      {(!info.needsFactor || info.factors.totp || recovery) && <button type="submit" className={btnPrimary} disabled={!ready || (info.needsFactor && !code)} data-testid="id-reset-submit">{t('idContinue')}</button>}
      {info.needsFactor && info.factors.passkeys > 0 && <button type="button" className={btn} disabled={!ready} onClick={() => finish({ webauthn: signWithKey })}>{t('idUseKey')}</button>}
      {info.needsFactor && info.factors.recoveryLeft > 0 && <button type="button" className={`${btn} self-start`} onClick={() => { setRecovery(!recovery); setCode(''); }}>{recovery ? t('idUseApp') : t('idUseCode')}</button>}
      <Alert text={error} />
    </Form>
  );
}
