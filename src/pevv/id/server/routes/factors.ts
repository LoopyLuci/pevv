/** Second-factor sign-in, step-up, and managing factors. */
import { server as opaque } from '@serenity-kit/opaque';
import { factorsOf, hasSecondFactor, opaqueText, publicAccount } from '../accounts';
import type { Account } from '../app';
import { bad, forbidden, notFound, unauthorized } from '../errors';
import { assertionOptions, checkTotp, newRecoveryCodes, newTotpSeed, passkeysOf, proveFactor, register, registrationOptions, saveChallenge, takeChallenge } from '../factors';
import { deliver, str, type Ctx, type Route } from '../http';
import { FACTOR, LOGIN_PAIR } from '../limits';
import { elevate, revokeSessions } from '../sessions';

/** After any good second factor: finish a half-done sign-in, or mark this session as stepped up. */
function accept(c: Ctx, amr: string) {
  const wasHalf = c.session.state === 'mfa';
  const { token } = elevate(c.app, c.session, amr);
  if (wasHalf) c.app.audit(c.account.id, 'login', '', c.ip, { amr });
  return { state: 'full', account: publicAccount(c.account), ...deliver(c, token, c.session.kind) };
}

/** The first factor makes recovery codes and ends other sessions; the last one removed takes the codes with it. */
function factorAdded(c: Ctx, first: boolean, what: string): { recoveryCodes?: string[] } {
  c.app.audit(c.account.id, 'factor.added', what, c.ip);
  c.app.notify(c.account, `${what} was added`);
  if (!first) return {};
  revokeSessions(c.app, c.account.id, c.session.id);
  return { recoveryCodes: newRecoveryCodes(c.app, c.account.id) };
}

function factorRemoved(c: Ctx, what: string): void {
  if (!hasSecondFactor(factorsOf(c.app, c.app.account(c.account.id) as Account))) c.app.db.run('DELETE FROM recovery_codes WHERE account_id = ?', c.account.id);
  c.app.audit(c.account.id, 'factor.removed', what, c.ip);
  c.app.notify(c.account, `${what} was removed`);
}

export const factorRoutes: Route[] = [
  // Verifying an existing factor is all an `mfa` session may do.
  { method: 'POST', path: '/api/v1/mfa/totp', auth: 'session', authRoute: true, handler: async (c) => accept(c, await proveFactor(c.app, c.account, { code: str(c, 'code', 20) })) },
  { method: 'POST', path: '/api/v1/mfa/recovery', auth: 'session', authRoute: true, handler: async (c) => accept(c, await proveFactor(c.app, c.account, { recoveryCode: str(c, 'recoveryCode', 40) })) },
  { method: 'POST', path: '/api/v1/mfa/webauthn/options', auth: 'session', authRoute: true, handler: (c) => assertionOptions(c.app, c.account.id, 'wa-mfa', { sessionId: c.session.id }) },
  {
    method: 'POST', path: '/api/v1/mfa/webauthn/finish', auth: 'session', authRoute: true,
    handler: async (c) => accept(c, await proveFactor(c.app, c.account, { webauthn: { challengeId: str(c, 'challengeId', 64), response: c.body.response, kind: 'wa-mfa', expect: { sessionId: c.session.id } } })),
  },

  // Step-up for an account without a second factor: the password again.
  {
    method: 'POST', path: '/api/v1/step-up/password/start', auth: 'full', authRoute: true,
    handler: (c) => {
      if (hasSecondFactor(factorsOf(c.app, c.account))) throw forbidden('use your second factor', 'use-factor');
      const key = `su:${c.account.id}`;
      c.app.limits.check(key, c.app.now());
      c.app.limits.hit(key, LOGIN_PAIR, c.app.now());
      let out;
      try {
        out = opaque.startLogin({
          serverSetup: c.app.keys.file.opaqueSetup, userIdentifier: c.account.name_lower,
          registrationRecord: c.app.openField('accounts', 'record', c.account.id, c.account.record),
          startLoginRequest: opaqueText(str(c, 'request', 1024)),
        });
      } catch {
        throw bad('not a valid sign-in message');
      }
      return { attempt: saveChallenge(c.app, 'stepup', c.account.id, { state: out.serverLoginState, sessionId: c.session.id }, 120), response: out.loginResponse };
    },
  },
  {
    method: 'POST', path: '/api/v1/step-up/password/finish', auth: 'full', authRoute: true,
    handler: (c) => {
      if (hasSecondFactor(factorsOf(c.app, c.account))) throw forbidden('use your second factor', 'use-factor');
      const ch = takeChallenge<{ state: string; sessionId: string }>(c.app, str(c, 'attempt', 64), 'stepup');
      if (ch.accountId !== c.account.id || ch.data.sessionId !== c.session.id) throw unauthorized('that step belongs to another session', 'expired');
      try {
        opaque.finishLogin({ serverLoginState: ch.data.state, finishLoginRequest: str(c, 'finish', 1024) });
      } catch {
        throw unauthorized('the password is wrong', 'credentials');
      }
      c.app.limits.clear(`su:${c.account.id}`);
      return accept(c, 'pwd');
    },
  },

  {
    method: 'GET', path: '/api/v1/factors', auth: 'full',
    handler: (c) => ({
      ...factorsOf(c.app, c.account),
      keys: passkeysOf(c.app, c.account.id).map((p) => {
        const r = p as unknown as { id: string; name: string; created: number; last_used: number | null; backed_up: number };
        return { id: r.id, name: r.name, created: r.created, lastUsed: r.last_used, synced: !!r.backed_up };
      }),
    }),
  },
  {
    method: 'POST', path: '/api/v1/factors/totp/begin', auth: 'stepup',
    handler: (c) => {
      if (c.account.totp_confirmed) throw forbidden('an authenticator app is set up already', 'exists');
      return newTotpSeed(c.app, c.account);
    },
  },
  {
    method: 'POST', path: '/api/v1/factors/totp/confirm', auth: 'stepup',
    handler: async (c) => {
      if (c.account.totp_confirmed || !c.account.totp_secret) throw bad('start again');
      const key = `mfa:${c.account.id}`;
      c.app.limits.check(key, c.app.now());
      c.app.limits.hit(key, FACTOR, c.app.now());
      const first = !hasSecondFactor(factorsOf(c.app, c.account));
      if (!(await checkTotp(c.app, c.account, str(c, 'code', 20)))) throw unauthorized('that code is wrong; check the clock on your device', 'bad-factor');
      c.app.limits.clear(key);
      c.app.db.run('UPDATE accounts SET totp_confirmed = 1 WHERE id = ?', c.account.id);
      return factorAdded(c, first, 'An authenticator app');
    },
  },
  {
    method: 'POST', path: '/api/v1/factors/totp/remove', auth: 'stepup',
    handler: (c) => {
      c.app.db.run("UPDATE accounts SET totp_secret = '', totp_confirmed = 0, totp_last_step = 0 WHERE id = ?", c.account.id);
      factorRemoved(c, 'The authenticator app');
      return { ok: true };
    },
  },
  { method: 'POST', path: '/api/v1/factors/passkey/options', auth: 'stepup', handler: (c) => registrationOptions(c.app, c.account, { sessionId: c.session.id }) },
  {
    method: 'POST', path: '/api/v1/factors/passkey/register', auth: 'stepup',
    handler: async (c) => {
      const first = !hasSecondFactor(factorsOf(c.app, c.account));
      await register(c.app, c.account, str(c, 'challengeId', 64), c.body.response, str(c, 'name', 60), c.session.id);
      return factorAdded(c, first, 'A security key or passkey');
    },
  },
  {
    method: 'POST', path: '/api/v1/factors/passkey/remove', auth: 'stepup',
    handler: (c) => {
      if (c.app.db.run('DELETE FROM passkeys WHERE id = ? AND account_id = ?', str(c, 'id', 1024), c.account.id) !== 1) throw notFound('authenticator');
      factorRemoved(c, 'A security key or passkey');
      return { ok: true };
    },
  },
  {
    method: 'POST', path: '/api/v1/factors/recovery/regenerate', auth: 'stepup',
    handler: (c) => {
      if (!hasSecondFactor(factorsOf(c.app, c.account))) throw bad('set up a second factor first');
      c.app.audit(c.account.id, 'recovery-codes.regenerated', '', c.ip);
      c.app.notify(c.account, 'New recovery codes were made');
      return { recoveryCodes: newRecoveryCodes(c.app, c.account.id) };
    },
  },
];
