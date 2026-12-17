/** Registration, sign-in (password and passkey), email verification and recovery. Everything here is reachable signed out. */
import { server as opaque } from '@serenity-kit/opaque';
import { PROTOCOL } from '../../shared/protocol';
import { checkEmail, checkName, factorsOf, hasSecondFactor, insertAccount, nameTaken, opaqueText, publicAccount, registrationResponse, revokeGrants, setRecord } from '../accounts';
import type { Account, App } from '../app';
import { ApiError, bad, conflict, forbidden, unauthorized } from '../errors';
import { assertionOptions, assertPasskey, proveFactor, saveChallenge, takeChallenge } from '../factors';
import { cookie, deliver, deviceCookie, sessionKind, str, type Ctx, type Route } from '../http';
import { LOGIN_KNOWN, LOGIN_NAME, LOGIN_PAIR, RESET_MAIL, type Policy } from '../limits';
import { createSession, revokeSessions } from '../sessions';
import { secret, sha256hex } from '../suite';

const DEVICE_YEAR = 365 * 86_400;

interface Invite { hash: string; email: string; admin: number }

function invite(c: Ctx): Invite | undefined {
  const t = str(c, 'invite', 200, false);
  if (!t) return undefined;
  const r = c.app.db.get<Invite>('SELECT hash, email, admin FROM invites WHERE hash = ? AND expires > ?', sha256hex(t), c.app.now());
  if (!r) throw forbidden('that invitation is not valid any more', 'invite');
  return r;
}

function mayRegister(c: Ctx): Invite | undefined {
  const i = invite(c);
  if (c.app.config.registration === 'closed') throw forbidden('registration is closed', 'closed');
  if (c.app.config.registration === 'invite' && !i) throw forbidden('you need an invitation to register', 'invite');
  return i;
}

export function sendVerification(app: App, a: Account, email: string): void {
  const t = app.mailToken(a.id, 'verify', 1800, { email });
  app.send(email, 'confirm your address', `Confirm this address for the account "${a.name}":\n\n${app.link('/verify', t)}\n\nThe link works once, for 30 minutes.`);
}

/** Every outstanding way into the account ends. */
function signOutEverything(app: App, accountId: string): void {
  revokeSessions(app, accountId);
  revokeGrants(app, accountId, true);
  app.db.run("DELETE FROM mail_tokens WHERE account_id = ? AND purpose <> 'verify'", accountId);
  app.db.run('DELETE FROM known_devices WHERE account_id = ?', accountId);
}

/** Remember this browser, so a stranger's wrong guesses do not lock its owner out. */
function rememberDevice(c: Ctx, accountId: string): void {
  const t = secret();
  const old = c.cookies[deviceCookie(c.app)];
  if (old) c.app.db.run('DELETE FROM known_devices WHERE hash = ?', sha256hex(old));
  c.app.db.run('INSERT INTO known_devices(hash, account_id, created, last_used) VALUES(?,?,?,?)', sha256hex(t), accountId, c.app.now(), c.app.now());
  c.setCookies.push(cookie(c.app, deviceCookie(c.app), t, DEVICE_YEAR));
}

/** Which counters this password attempt is charged to. */
function loginLimits(c: Ctx, nameLower: string): [string, Policy][] {
  const t = c.cookies[deviceCookie(c.app)];
  if (t) {
    const hash = sha256hex(t);
    const known = c.app.db.get('SELECT 1 FROM known_devices k JOIN accounts a ON a.id = k.account_id WHERE k.hash = ? AND a.name_lower = ?', hash, nameLower);
    if (known) return [[`ld:${nameLower}:${hash}`, LOGIN_KNOWN]];
  }
  return [[`lp:${nameLower}:${c.ip}`, LOGIN_PAIR], [`lg:${nameLower}`, LOGIN_NAME]];
}

/** Finish a sign-in: a full session, or one that waits for the second factor. */
export function signIn(c: Ctx, a: Account, amr: string, strong: boolean, kind: 'cookie' | 'bearer') {
  const factors = factorsOf(c.app, a);
  const state = !strong && hasSecondFactor(factors) ? 'mfa' : 'full';
  const { token } = createSession(c.app, { accountId: a.id, state, kind, amr, ip: c.ip, agent: c.headers['user-agent'] ?? '' });
  c.app.audit(a.id, state === 'full' ? 'login' : 'login.first-factor', '', c.ip, { amr });
  if (state === 'full' && kind === 'cookie') rememberDevice(c, a.id);
  return { state, account: state === 'full' ? publicAccount(a) : { name: a.name }, factors, ...deliver(c, token, kind) };
}

/** With mail configured, an unverified account learns that only after proving who it is. */
function requireVerified(app: App, a: Account): void {
  if (!app.mail || a.email_verified) return;
  if (a.email) sendVerification(app, a, a.email);
  throw forbidden('confirm your email address first; a new link was sent', 'email-unverified');
}

/** The account a recovery link belongs to, and whether it must still prove a second factor. */
function recovery(c: Ctx) {
  const r = c.app.readMailToken(c.body.token, 'reset');
  if (!r) throw forbidden('that link is not valid any more', 'link');
  const factors = factorsOf(c.app, r.account);
  const removeFactors = r.data.removeFactors === true;
  return { ...r, factors, removeFactors, needsFactor: !removeFactors && hasSecondFactor(factors) };
}

export const authRoutes: Route[] = [
  {
    method: 'GET', path: '/.well-known/pevv-id', auth: 'public', oauth: true,
    handler: (c) => ({ ...c.app.keys.keySet(c.app.config.issuer), registration: c.app.config.registration, mail: !!c.app.mail, deviceCodeFlow: c.app.config.deviceCodeFlow, appName: c.app.config.appName }),
  },
  { method: 'GET', path: '/api/v1/config', auth: 'public', handler: (c) => ({ protocol: PROTOCOL, issuer: c.app.config.issuer, appName: c.app.config.appName, registration: c.app.config.registration, mail: !!c.app.mail }) },

  {
    method: 'POST', path: '/api/v1/register/start', auth: 'public', authRoute: true,
    handler: (c) => {
      mayRegister(c);
      const name = checkName(str(c, 'name', 64));
      if (nameTaken(c.app, name)) throw conflict('that name is taken', 'name-taken');
      return { response: registrationResponse(c.app, name, str(c, 'request', 1024)) };
    },
  },
  {
    method: 'POST', path: '/api/v1/register/finish', auth: 'public', authRoute: true,
    handler: (c) => {
      const i = mayRegister(c);
      const name = checkName(str(c, 'name', 64));
      const email = checkEmail(str(c, 'email', 254, false), !!c.app.mail) || i?.email || '';
      const record = str(c, 'record', 1024);
      const a = c.app.db.tx(() => {
        // An invitation is spent by the account it makes.
        if (i && c.app.db.run('DELETE FROM invites WHERE hash = ?', i.hash) !== 1) throw forbidden('that invitation is not valid any more', 'invite');
        return insertAccount(c.app, {
          name, email, record, role: i?.admin ? 'admin' : 'user', displayName: str(c, 'displayName', 100, false),
          // Mail sent to the invited address proves it.
          emailVerified: !!i?.email && i.email.toLowerCase() === email.toLowerCase(),
        });
      });
      c.app.audit(a.id, 'account.create', a.name, c.ip, { invited: !!i });
      const verify = !!c.app.mail && !a.email_verified && !!a.email;
      if (verify) sendVerification(c.app, a, a.email);
      return { account: publicAccount(a), verifyEmail: verify };
    },
  },

  {
    method: 'POST', path: '/api/v1/login/start', auth: 'public', authRoute: true,
    handler: (c) => {
      const nameLower = str(c, 'name', 64).toLowerCase();
      const request = opaqueText(str(c, 'request', 1024));
      const limits = loginLimits(c, nameLower);
      const now = c.app.now();
      for (const [k] of limits) c.app.limits.check(k, now);
      // Every start is one possible guess (OPAQUE lets the client test it without finishing), so starts are what is counted.
      for (const [k, p] of limits) c.app.limits.hit(k, p, now);
      const a = c.app.accountByName(nameLower);
      const usable = a && !a.disabled ? a : undefined;
      let out;
      try {
        out = opaque.startLogin({
          serverSetup: c.app.keys.file.opaqueSetup,
          userIdentifier: nameLower,
          // No account: OPAQUE's fake answer, so the reply does not say whether the name exists.
          registrationRecord: usable ? c.app.openField('accounts', 'record', usable.id, usable.record) : null,
          startLoginRequest: request,
        });
      } catch {
        throw bad('not a valid sign-in message');
      }
      const attempt = saveChallenge(c.app, 'login', usable?.id ?? '', { state: out.serverLoginState, limits: limits.map(([k]) => k) }, 120);
      return { attempt, response: out.loginResponse };
    },
  },
  {
    method: 'POST', path: '/api/v1/login/finish', auth: 'public', authRoute: true,
    handler: (c) => {
      const kind = sessionKind(c);
      const ch = takeChallenge<{ state: string; limits: string[] }>(c.app, str(c, 'attempt', 64), 'login');
      const fail = () => unauthorized('the name or password is wrong', 'credentials');
      try {
        opaque.finishLogin({ serverLoginState: ch.data.state, finishLoginRequest: str(c, 'finish', 1024) });
      } catch {
        if (ch.accountId) c.app.audit(ch.accountId, 'login.failed', '', c.ip);
        throw fail();
      }
      const a = ch.accountId ? c.app.account(ch.accountId) : undefined;
      if (!a || a.disabled) throw fail();
      for (const k of ch.data.limits) {
        if (k.startsWith('lg:')) c.app.limits.undo(k, LOGIN_NAME);
        else c.app.limits.clear(k);
      }
      requireVerified(c.app, a);
      return signIn(c, a, 'pwd', false, kind);
    },
  },
  {
    method: 'POST', path: '/api/v1/login/passkey/options', auth: 'public', authRoute: true,
    handler: (c) => assertionOptions(c.app, '', 'wa-login'),
  },
  {
    method: 'POST', path: '/api/v1/login/passkey/finish', auth: 'public', authRoute: true,
    handler: async (c) => {
      const kind = sessionKind(c);
      // Without a password the authenticator must have checked the person (PIN or biometric).
      const id = await assertPasskey(c.app, str(c, 'challengeId', 64), 'wa-login', c.body.response, true);
      const a = c.app.account(id);
      if (!a || a.disabled) throw unauthorized('this account cannot sign in', 'credentials');
      requireVerified(c.app, a);
      return signIn(c, a, 'hwk user mfa', true, kind);
    },
  },

  {
    method: 'POST', path: '/api/v1/email/verify', auth: 'public', authRoute: true,
    handler: (c) => {
      const r = c.app.readMailToken(c.body.token, 'verify');
      if (!r) throw forbidden('that link is not valid any more', 'link');
      const email = String(r.data.email ?? '');
      c.app.db.run('DELETE FROM mail_tokens WHERE hash = ?', r.hash);
      if (c.app.db.get('SELECT 1 FROM accounts WHERE email_lower = ? AND email_verified = 1 AND id <> ?', email.toLowerCase(), r.account.id)) {
        throw conflict('that address already belongs to another account', 'email-taken');
      }
      const old = r.account.email_verified ? r.account.email : '';
      c.app.db.run('UPDATE accounts SET email = ?, email_lower = ?, email_verified = 1 WHERE id = ?', email, email.toLowerCase(), r.account.id);
      c.app.audit(r.account.id, 'email.verified', '', c.ip);
      if (old && old.toLowerCase() !== email.toLowerCase()) {
        c.app.send(old, 'your address was changed', `The address of the account "${r.account.name}" is now another one. If this was not you, tell your administrator.`);
      }
      return { ok: true };
    },
  },

  {
    method: 'POST', path: '/api/v1/recovery/request', auth: 'public', authRoute: true,
    handler: (c) => {
      const login = str(c, 'login', 254).toLowerCase();
      const a = c.app.db.get<Account>('SELECT * FROM accounts WHERE disabled = 0 AND (name_lower = ? OR (email_lower = ? AND email_verified = 1))', login, login);
      if (a && a.email && a.email_verified && c.app.mail) {
        const key = `rm:${a.id}`;
        try {
          c.app.limits.check(key, c.app.now());
          c.app.limits.hit(key, RESET_MAIL, c.app.now());
          const t = c.app.mailToken(a.id, 'reset', 1800);
          c.app.send(a.email, 'reset your password', `Set a new password for "${a.name}":\n\n${c.app.link('/reset', t)}\n\nThe link works once, for 30 minutes. If you did not ask for it, ignore this message.`);
          c.app.audit(a.id, 'recovery.requested', '', c.ip);
        } catch (e) {
          if (!(e instanceof ApiError)) throw e;
        }
      }
      // The same answer whether or not anything was sent.
      return { ok: true };
    },
  },
  {
    method: 'POST', path: '/api/v1/recovery/start', auth: 'public', authRoute: true,
    handler: (c) => {
      const r = recovery(c);
      return { name: r.account.name, needsFactor: r.needsFactor, factors: r.factors, response: registrationResponse(c.app, r.account.name, str(c, 'request', 1024)) };
    },
  },
  {
    method: 'POST', path: '/api/v1/recovery/webauthn', auth: 'public', authRoute: true,
    handler: (c) => {
      const r = recovery(c);
      return assertionOptions(c.app, r.account.id, 'wa-recovery', { token: r.hash });
    },
  },
  {
    method: 'POST', path: '/api/v1/recovery/finish', auth: 'public', authRoute: true,
    handler: async (c) => {
      const r = recovery(c);
      const record = opaqueText(str(c, 'record', 1024));
      if (r.needsFactor) {
        const challengeId = str(c, 'challengeId', 64, false);
        const code = str(c, 'code', 20, false);
        const recoveryCode = str(c, 'recoveryCode', 40, false);
        if (!challengeId && !code && !recoveryCode) throw unauthorized('your second factor is needed to finish', 'second-factor');
        await proveFactor(c.app, r.account, {
          code, recoveryCode,
          ...(challengeId ? { webauthn: { challengeId, response: c.body.response, kind: 'wa-recovery', expect: { token: r.hash } } } : {}),
        });
      }
      c.app.db.tx(() => {
        if (c.app.db.run('DELETE FROM mail_tokens WHERE hash = ?', r.hash) !== 1) throw forbidden('that link is not valid any more', 'link');
        setRecord(c.app, r.account.id, record);
        if (r.removeFactors) {
          c.app.db.run("UPDATE accounts SET totp_secret = '', totp_confirmed = 0 WHERE id = ?", r.account.id);
          c.app.db.run('DELETE FROM passkeys WHERE account_id = ?', r.account.id);
          c.app.db.run('DELETE FROM recovery_codes WHERE account_id = ?', r.account.id);
        }
        // Using a mailed link proves the address.
        if (r.data.mailed !== false && r.account.email && !c.app.db.get('SELECT 1 FROM accounts WHERE email_lower = ? AND email_verified = 1 AND id <> ?', r.account.email_lower, r.account.id)) {
          if (c.app.mail) c.app.db.run('UPDATE accounts SET email_verified = 1 WHERE id = ?', r.account.id);
        }
        signOutEverything(c.app, r.account.id);
        c.app.db.run("DELETE FROM limits WHERE key = ? OR key LIKE ? ESCAPE '\\' OR key LIKE ? ESCAPE '\\'",
          `lg:${r.account.name_lower}`, `lp:${likeLiteral(r.account.name_lower)}:%`, `ld:${likeLiteral(r.account.name_lower)}:%`);
      });
      c.app.audit(r.account.id, 'recovery.finished', '', c.ip, { factorsRemoved: r.removeFactors });
      c.app.notify(c.app.account(r.account.id)!, 'The password was reset');
      return { ok: true };
    },
  },

  {
    method: 'POST', path: '/api/v1/device-link/request', auth: 'public', authRoute: true,
    handler: (c) => {
      const a = c.app.accountByName(str(c, 'name', 64));
      if (a && !a.disabled && a.email && a.email_verified && c.app.mail) {
        const key = `dl:${a.id}`;
        try {
          c.app.limits.check(key, c.app.now());
          c.app.limits.hit(key, RESET_MAIL, c.app.now());
          const t = c.app.mailToken(a.id, 'device-link', 900);
          c.app.send(a.email, 'trust this browser', `Open this on the browser you want to sign in from:\n\n${c.app.link('/trust', t)}\n\nThe link works once, for 15 minutes. It does not sign you in.`);
        } catch (e) {
          if (!(e instanceof ApiError)) throw e;
        }
      }
      return { ok: true };
    },
  },
  {
    method: 'POST', path: '/api/v1/device-link/accept', auth: 'public', authRoute: true,
    handler: (c) => {
      const r = c.app.readMailToken(c.body.token, 'device-link');
      if (!r) throw forbidden('that link is not valid any more', 'link');
      c.app.db.run('DELETE FROM mail_tokens WHERE hash = ?', r.hash);
      rememberDevice(c, r.account.id);
      return { ok: true };
    },
  },
];

const likeLiteral = (s: string): string => s.replace(/[\\%_]/g, (ch) => `\\${ch}`);
