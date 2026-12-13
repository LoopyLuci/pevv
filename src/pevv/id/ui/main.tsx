/** The account pages the PEVV ID server serves (account.html). Built by vite.account.config.ts. */
import { StrictMode, useCallback, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import '../../../styles/globals.css';
import { initLocale, useLocaleStore } from '../../host/locale';
import { initTheme } from '../../host/theme';
import { usePT } from '../../i18n';
import { btn } from '../../ui/styles';
import { Account } from './Account';
import { Admin } from './Admin';
import { Authorize, Device } from './Approve';
import { Orgs } from './Orgs';
import { api, go, SESSION_ENDED, StepUpProvider } from './kit';
import { Login, Recover, Register, Reset, Trust, Verify } from './SignIn';
import type { PublicAccount } from '../client/account';

/** Pages that work, or only make sense, signed out. */
const OPEN: Record<string, (p: { onSignedIn: () => void }) => React.ReactNode> = {
  '/register': Register, '/verify': Verify, '/recover': Recover, '/reset': Reset, '/trust': Trust,
};

function usePath(): string {
  const [path, setPath] = useState(location.pathname);
  useEffect(() => {
    const on = () => setPath(location.pathname);
    addEventListener('popstate', on);
    return () => removeEventListener('popstate', on);
  }, []);
  return path;
}

/** A component of its own: defined inside `App`, every render would remount the page and lose what it holds. */
const Narrow = ({ children }: { children: React.ReactNode }) => <div className="mx-auto flex w-full max-w-sm flex-col gap-3">{children}</div>;

function App() {
  const { t, locale } = usePT();
  const setLocale = useLocaleStore((s) => s.setLocale);
  const path = usePath();
  // `undefined`: not known yet; `null`: signed out.
  const [account, setAccount] = useState<PublicAccount | null | undefined>(undefined);
  const refresh = useCallback(() => {
    api.session().then((s) => setAccount(s.state === 'full' ? s.account : null), () => setAccount(null));
  }, []);
  useEffect(refresh, [refresh]);
  // The operator's name for this server (config.json, `appName`), so the sign-in page can be their product's.
  const [name, setName] = useState('');
  useEffect(() => {
    api.discovery().then((d) => { setName(d.appName); document.title = d.appName; }, () => undefined);
  }, []);
  // A password reset, or an ending elsewhere, leaves this page holding a session the server dropped.
  useEffect(() => {
    if (path === '/login') refresh();
    addEventListener(SESSION_ENDED, refresh);
    return () => removeEventListener(SESSION_ENDED, refresh);
  }, [path, refresh]);

  const signedIn = () => {
    refresh();
    if (location.pathname === '/login') go('/account', true);
  };
  const Open = OPEN[path];

  let body: React.ReactNode = null;
  if (Open) body = <Narrow><Open onSignedIn={signedIn} /></Narrow>;
  else if (account === null) body = <Narrow><Login onSignedIn={signedIn} /></Narrow>;
  else if (account) {
    body = (
      <StepUpProvider>
        <div className="mx-auto flex w-full max-w-2xl flex-col gap-3">
          {path === '/device' ? <Device /> : path === '/oauth/authorize' ? <Authorize /> : path === '/orgs' ? <Orgs /> : path === '/admin' && account.role === 'admin' ? <Admin /> : <Account account={account} />}
        </div>
      </StepUpProvider>
    );
  }

  return (
    <div className="flex h-full flex-col">
      <header className="flex flex-wrap items-center justify-between gap-2 border-b border-space-border/70 px-3 py-2">
        <h1 className="font-mono text-sm uppercase tracking-widest text-accent-cyan">{name || t('idTitle')}</h1>
        <nav className="flex flex-wrap gap-1">
          {account && (
            <>
              <button type="button" className={btn} aria-current={path === '/account' || path === '/'} onClick={() => go('/account')}>{t('idAccount')}</button>
              <button type="button" className={btn} aria-current={path === '/orgs'} onClick={() => go('/orgs')} data-testid="id-nav-orgs">{t('idOrgs')}</button>
              {account.role === 'admin' && <button type="button" className={btn} aria-current={path === '/admin'} onClick={() => go('/admin')} data-testid="id-nav-admin">{t('idAdmin')}</button>}
              <button type="button" className={btn} data-testid="id-signout" onClick={() => void api.logout().finally(() => { go('/login'); setAccount(null); })}>{t('idSignOut')}</button>
            </>
          )}
          <button type="button" className={btn} onClick={() => setLocale(locale === 'en' ? 'es' : 'en')} lang={locale === 'en' ? 'es' : 'en'}>{locale === 'en' ? 'Español' : 'English'}</button>
        </nav>
      </header>
      <main className="flex-1 overflow-y-auto p-3">{body}</main>
    </div>
  );
}

document.documentElement.classList.add('lv-pevv-app');
void initLocale();
initTheme();
createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
