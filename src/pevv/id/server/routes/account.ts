/** The signed-in user's own account: profile, address, password, sessions, API tokens, deletion, activity. */
import { checkEmail, factorsOf, lastAdmin, publicAccount, registrationResponse, revokeGrants, setRecord, soleOwnerOf } from '../accounts';
import { bad, conflict, notFound } from '../errors';
import { cookie, sessionCookie, str, strList, type Route } from '../http';
import { revokeSessions, steppedUp } from '../sessions';
import { newId, secret, sha256hex } from '../suite';
import { sendVerification } from './auth';

export const accountRoutes: Route[] = [
  {
    method: 'GET', path: '/api/v1/session', auth: 'session',
    handler: (c) => ({
      state: c.session.state,
      account: c.session.state === 'full' ? publicAccount(c.account) : { name: c.account.name },
      factors: factorsOf(c.app, c.account),
      steppedUp: steppedUp(c.app, c.session),
      expires: c.session.expires,
    }),
  },
  {
    method: 'POST', path: '/api/v1/logout', auth: 'session',
    handler: (c) => {
      c.app.db.run('DELETE FROM sessions WHERE id = ?', c.session.id);
      c.setCookies.push(cookie(c.app, sessionCookie(c.app), '', 0));
      return { ok: true };
    },
  },
  {
    method: 'POST', path: '/api/v1/account', auth: 'full',
    handler: (c) => {
      c.app.db.run('UPDATE accounts SET display_name = ? WHERE id = ?', str(c, 'displayName', 100, false), c.account.id);
      return publicAccount(c.app.account(c.account.id)!);
    },
  },
  {
    method: 'POST', path: '/api/v1/email', auth: 'stepup',
    handler: (c) => {
      const email = checkEmail(str(c, 'email', 254), true);
      c.app.audit(c.account.id, 'email.change-requested', '', c.ip);
      if (c.app.mail) {
        // Nothing changes until the new address is confirmed; the old one is told then and now.
        sendVerification(c.app, c.account, email);
        c.app.notify(c.account, 'A change of email address was asked for');
        return { verifyEmail: true };
      }
      c.app.db.run('UPDATE accounts SET email = ?, email_lower = ?, email_verified = 0 WHERE id = ?', email, email.toLowerCase(), c.account.id);
      return { verifyEmail: false };
    },
  },
  {
    method: 'POST', path: '/api/v1/password/start', auth: 'stepup',
    handler: (c) => ({ response: registrationResponse(c.app, c.account.name, str(c, 'request', 1024)) }),
  },
  {
    method: 'POST', path: '/api/v1/password/finish', auth: 'stepup',
    handler: (c) => {
      setRecord(c.app, c.account.id, str(c, 'record', 1024));
      revokeSessions(c.app, c.account.id, c.session.id);
      revokeGrants(c.app, c.account.id, c.body.revokeDevices === true);
      c.app.db.run("DELETE FROM mail_tokens WHERE account_id = ? AND purpose <> 'verify'", c.account.id);
      c.app.audit(c.account.id, 'password.changed', '', c.ip, { devicesRevoked: c.body.revokeDevices === true });
      c.app.notify(c.account, 'The password was changed');
      return { ok: true };
    },
  },
  {
    method: 'DELETE', path: '/api/v1/account', auth: 'stepup',
    handler: (c) => {
      if (lastAdmin(c.app, c.account)) throw conflict('the last administrator cannot be deleted');
      const org = soleOwnerOf(c.app, c.account.id);
      if (org) throw conflict(`you are the only owner of "${org}"; make someone else an owner first`);
      c.app.db.tx(() => {
        // The name is never given out again, so no one inherits what it could do elsewhere.
        c.app.db.run('INSERT OR IGNORE INTO retired_names(name_lower) VALUES(?)', c.account.name_lower);
        c.app.db.run('DELETE FROM accounts WHERE id = ?', c.account.id);
      });
      c.app.audit(c.account.id, 'account.deleted', c.account.name, c.ip);
      c.setCookies.push(cookie(c.app, sessionCookie(c.app), '', 0));
      return { ok: true };
    },
  },

  {
    method: 'GET', path: '/api/v1/sessions', auth: 'full',
    handler: (c) => ({
      sessions: c.app.db.all<{ id: string; created: number; last_used: number; expires: number; ip: string; agent: string }>(
        "SELECT id, created, last_used, expires, ip, agent FROM sessions WHERE account_id = ? AND expires > ? AND state = 'full' ORDER BY created DESC", c.account.id, c.app.now())
        .map((s) => ({ ...s, current: s.id === c.session.id })),
    }),
  },
  {
    method: 'POST', path: '/api/v1/sessions/revoke', auth: 'full',
    handler: (c) => {
      if (c.app.db.run('DELETE FROM sessions WHERE id = ? AND account_id = ?', str(c, 'id', 64), c.account.id) !== 1) throw notFound('session');
      c.app.audit(c.account.id, 'session.revoked', '', c.ip);
      return { ok: true };
    },
  },

  {
    method: 'GET', path: '/api/v1/tokens', auth: 'full',
    handler: (c) => ({
      tokens: c.app.db.all<{ id: string; name: string; audience: string; scopes: string; created: number; expires: number; last_used: number | null }>(
        'SELECT id, name, audience, scopes, created, expires, last_used FROM api_tokens WHERE account_id = ? ORDER BY created DESC', c.account.id)
        .map((t) => ({ ...t, scopes: t.scopes.split(' ') })),
      audiences: c.app.db.all<{ id: string; scopes: string }>('SELECT id, scopes FROM audiences ORDER BY id').map((a) => ({ id: a.id, scopes: a.scopes.split(' ') })),
    }),
  },
  {
    method: 'POST', path: '/api/v1/tokens', auth: 'stepup',
    handler: (c) => {
      const audience = str(c, 'audience', 300);
      const known = c.app.db.get<{ scopes: string }>('SELECT scopes FROM audiences WHERE id = ?', audience);
      if (!known) throw bad('no such audience');
      const scopes = strList(c, 'scopes');
      if (!scopes.length || scopes.some((s) => !known.scopes.split(' ').includes(s))) throw bad(`choose scopes from: ${known.scopes}`, 'bad-scope');
      const days = Number(c.body.days ?? 90);
      if (!Number.isInteger(days) || days < 1 || days > 366) throw bad('a token lasts 1 to 366 days');
      const name = str(c, 'name', 60);
      const token = secret('pvt_');
      c.app.db.run('INSERT INTO api_tokens(id, hash, account_id, name, audience, scopes, created, expires) VALUES(?,?,?,?,?,?,?,?)',
        newId(), sha256hex(token), c.account.id, name, audience, scopes.join(' '), c.app.now(), c.app.now() + days * 86_400);
      c.app.audit(c.account.id, 'token.created', name, c.ip, { audience, scopes });
      c.app.notify(c.account, `An API token "${name}" was made`);
      return { token };
    },
  },
  {
    method: 'POST', path: '/api/v1/tokens/revoke', auth: 'full',
    handler: (c) => {
      if (c.app.db.run('DELETE FROM api_tokens WHERE id = ? AND account_id = ?', str(c, 'id', 64), c.account.id) !== 1) throw notFound('token');
      c.app.audit(c.account.id, 'token.revoked', '', c.ip);
      return { ok: true };
    },
  },

  {
    method: 'GET', path: '/api/v1/audit', auth: 'full',
    handler: (c) => ({ events: c.app.db.all('SELECT ts, action, target, ip FROM audit WHERE actor = ? ORDER BY id DESC LIMIT 100', c.account.id) }),
  },
  {
    method: 'POST', path: '/api/v1/consents/revoke', auth: 'full',
    handler: (c) => {
      const client = str(c, 'clientId', 64);
      c.app.db.run('DELETE FROM consents WHERE account_id = ? AND client_id = ?', c.account.id, client);
      c.app.db.run('UPDATE grants SET revoked = 1 WHERE account_id = ? AND client_id = ?', c.account.id, client);
      return { ok: true };
    },
  },
  {
    method: 'GET', path: '/api/v1/consents', auth: 'full',
    handler: (c) => ({ apps: c.app.db.all('SELECT k.client_id AS clientId, x.name, k.scopes FROM consents k JOIN clients x ON x.id = k.client_id WHERE k.account_id = ?', c.account.id) }),
  },
];
