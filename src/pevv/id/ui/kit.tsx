/** The small parts every account page uses: the API client, busy/error state, step-up, and form pieces. */
import { createContext, useCallback, useContext, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
import qrcode from 'qrcode-generator';
import { usePT, type PKey } from '../../i18n';
import { btn, btnPrimary, input, label } from '../../ui/styles';
import { AccountClient, type Ceremony, type Factors } from '../client/account';
import { IdError } from '../client/http';

export const api = new AccountClient();

export const signWithKey: Ceremony = (options) => startAuthentication({ optionsJSON: options as Parameters<typeof startAuthentication>[0]['optionsJSON'] });
export const makeKey: Ceremony = (options) => startRegistration({ optionsJSON: options as Parameters<typeof startRegistration>[0]['optionsJSON'] });

/** Fired when the server no longer knows this browser's session. */
export const SESSION_ENDED = 'pevv-id-session-ended';

/** Move within the single page. */
export function go(path: string, replace = false): void {
  history[replace ? 'replaceState' : 'pushState'](null, '', path);
  dispatchEvent(new PopStateEvent('popstate'));
}

/** A token from the link's fragment; taken out of the address bar (and history) at once. */
export function useLinkToken(): string {
  const [token] = useState(() => location.hash.slice(1));
  useEffect(() => { if (location.hash) history.replaceState(null, '', location.pathname + location.search); }, []);
  return token;
}

const ERRORS: Record<string, PKey> = {
  credentials: 'idErrCredentials', 'too-many-attempts': 'idErrAttempts', 'too-many-requests': 'idErrAttempts', 'bad-factor': 'idErrFactor', 'name-taken': 'idErrNameTaken',
  invite: 'idErrInvite', link: 'idErrLink', 'email-unverified': 'idErrUnverified', webauthn: 'idErrKey', expired: 'idErrExpired',
};

export function useErrorText(): (e: unknown) => string {
  const { t } = usePT();
  return useCallback((e: unknown) => {
    if (e instanceof IdError) return ERRORS[e.code] ? t(ERRORS[e.code]!) : e.message;
    // A ceremony the person cancelled.
    if (e instanceof Error && e.name === 'NotAllowedError') return t('idErrKey');
    return t('idErrNetwork');
  }, [t]);
}

type Guard = <T>(f: () => Promise<T>) => Promise<T>;
export const StepUpContext = createContext<Guard>((f) => f());

/** Run actions, one at a time, showing what went wrong. An action that needs a fresh proof asks for it and goes on. */
export function useAction() {
  const guard = useContext(StepUpContext);
  const describe = useErrorText();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const run = useCallback(async (f: () => Promise<unknown>) => {
    setBusy(true);
    setError('');
    try {
      await guard(f);
      return true;
    } catch (e) {
      if (e instanceof IdError && e.status === 401 && e.code === 'unauthorized') dispatchEvent(new Event(SESSION_ENDED));
      if (!(e instanceof Error && e.message === 'cancelled')) setError(describe(e));
      return false;
    } finally {
      setBusy(false);
    }
  }, [guard, describe]);
  return { busy, error, run, setError };
}

export function Alert({ text }: { text: string }) {
  if (!text) return null;
  return <p role="alert" className="rounded border border-accent-red/40 bg-accent-red/10 px-2 py-1 text-xs text-red-200" data-testid="id-error">{text}</p>;
}

export function Note({ children }: { children: ReactNode }) {
  return <p className="text-xs text-ink-secondary" role="status">{children}</p>;
}

export function Field({ name, value, onChange, type = 'text', autoComplete, testId, autoFocus, required }: {
  name: string; value: string; onChange: (v: string) => void; type?: string; autoComplete?: string; testId?: string; autoFocus?: boolean; required?: boolean;
}) {
  return (
    <label className={label}>
      {name}
      <input className={input} type={type} value={value} autoComplete={autoComplete} data-testid={testId} autoFocus={autoFocus} required={required} spellCheck={false} autoCapitalize="none" onChange={(e) => onChange(e.target.value)} />
    </label>
  );
}

export function Form({ onSubmit, children, testId }: { onSubmit: () => void; children: ReactNode; testId?: string }) {
  return (
    <form className="flex flex-col gap-2" data-testid={testId} onSubmit={(e: FormEvent) => { e.preventDefault(); onSubmit(); }}>
      {children}
    </form>
  );
}

export function Qr({ text }: { text: string }) {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const qr = qrcode(0, 'M');
    qr.addData(text);
    qr.make();
    const n = qr.getModuleCount(), margin = 4, scale = 5;
    canvas.width = canvas.height = (n + margin * 2) * scale;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.fillStyle = '#fff';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = '#000';
    for (let r = 0; r < n; r++) for (let c = 0; c < n; c++) if (qr.isDark(r, c)) ctx.fillRect((c + margin) * scale, (r + margin) * scale, scale, scale);
  }, [text]);
  return <canvas ref={ref} role="img" aria-label="QR code" className="h-auto w-56 max-w-full self-start rounded-lg bg-white" />;
}

/** A value shown once, with a copy button. */
export function Once({ title, value, testId }: { title: string; value: string; testId?: string }) {
  const { t } = usePT();
  const [copied, setCopied] = useState(false);
  return (
    <div className="flex flex-col gap-1 rounded-md border border-accent-gold/40 bg-accent-gold/5 p-2">
      <p className="text-xs text-accent-gold">{title}</p>
      <code className="break-all text-xs text-ink-primary" data-testid={testId}>{value}</code>
      <button type="button" className={`${btn} self-start`} onClick={() => void navigator.clipboard?.writeText(value).then(() => setCopied(true))}>{copied ? t('idCopied') : t('idCopy')}</button>
    </div>
  );
}

/** Code, security key or recovery code: the same choice at sign-in and at step-up. */
export function SecondFactor({ factors, onDone }: { factors: Factors; onDone: () => void }) {
  const { t } = usePT();
  const describe = useErrorText();
  const [mode, setMode] = useState<'totp' | 'recovery'>(factors.totp ? 'totp' : 'recovery');
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const prove = async (f: () => Promise<unknown>) => {
    setBusy(true);
    setError('');
    try { await f(); onDone(); } catch (e) { setError(describe(e)); setBusy(false); }
  };
  return (
    <div className="flex flex-col gap-2" data-testid="id-second-factor">
      {factors.passkeys > 0 && <button type="button" className={btnPrimary} disabled={busy} data-testid="id-mfa-key" onClick={() => void prove(() => api.securityKey(signWithKey))}>{t('idUseKey')}</button>}
      {(factors.totp || mode === 'recovery') && (
        <Form onSubmit={() => void prove(() => (mode === 'totp' ? api.totp(code.replace(/\s/g, '')) : api.recoveryCode(code.trim())))}>
          <Field name={mode === 'totp' ? t('idCode') : t('idRecoveryCode')} value={code} onChange={setCode} autoComplete={mode === 'totp' ? 'one-time-code' : 'off'} testId="id-mfa-code" autoFocus />
          <button type="submit" className={btnPrimary} disabled={busy || !code} data-testid="id-mfa-submit">{t('idContinue')}</button>
        </Form>
      )}
      {factors.recoveryLeft > 0 && (
        <button type="button" className={`${btn} self-start`} onClick={() => { setMode(mode === 'recovery' ? 'totp' : 'recovery'); setCode(''); }}>
          {mode === 'recovery' && factors.totp ? t('idUseApp') : t('idUseCode')}
        </button>
      )}
      <Alert text={error} />
    </div>
  );
}

/** Wrap the signed-in pages: when the server wants a fresh proof, ask, then repeat the action. */
export function StepUpProvider({ children }: { children: ReactNode }) {
  const { t } = usePT();
  const describe = useErrorText();
  const [pending, setPending] = useState<{ factors: Factors; done: (ok: boolean) => void } | null>(null);
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');

  const guard: Guard = useCallback(async (f) => {
    try {
      return await f();
    } catch (e) {
      if (!(e instanceof IdError && e.code === 'step-up-required')) throw e;
      const { factors } = await api.session();
      const ok = await new Promise<boolean>((done) => setPending({ factors, done }));
      setPending(null);
      setPassword('');
      setError('');
      if (!ok) throw new Error('cancelled');
      return f();
    }
  }, []);

  const hasFactor = !!pending && (pending.factors.totp || pending.factors.passkeys > 0);
  return (
    <StepUpContext.Provider value={guard}>
      {children}
      {pending && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-3" role="dialog" aria-modal="true" aria-label={t('idStepUp')}>
          <div className="flex w-full max-w-sm flex-col gap-3 rounded-lg border border-space-border bg-space-deep p-4" data-testid="id-stepup">
            <h2 className="text-sm font-semibold text-ink-primary">{t('idStepUp')}</h2>
            {hasFactor ? <SecondFactor factors={pending.factors} onDone={() => pending.done(true)} /> : (
              <Form onSubmit={() => { api.stepUpPassword(password).then(() => pending.done(true), (e: unknown) => setError(describe(e))); }}>
                <Field name={t('idPassword')} type="password" value={password} onChange={setPassword} autoComplete="current-password" testId="id-stepup-password" autoFocus />
                <button type="submit" className={btnPrimary} disabled={!password} data-testid="id-stepup-submit">{t('idConfirm')}</button>
                <Alert text={error} />
              </Form>
            )}
            <button type="button" className={btn} onClick={() => pending.done(false)}>{t('idCancel')}</button>
          </div>
        </div>
      )}
    </StepUpContext.Provider>
  );
}
