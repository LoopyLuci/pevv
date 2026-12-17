/** Instance administration. Reading needs an administrator; changing anything needs a fresh step-up too. */
import { unb64url } from '../../../bytes';
import { fingerprint } from '../../shared/signed';
import { checkEmail, checkName, lastAdmin, publicAccount, revokeGrants } from '../accounts';
import type { App } from '../app';
import { bad, conflict, notFound } from '../errors';
import { str, strList, type Ctx, type Route } from '../http';
import { revokeSessions } from '../sessions';
import { newId, secret, sha256hex } from '../suite';

const SCOPE = /^[a-z][a-z0-9:._-]{0,63}$/;

export function createInvite(app: App, o: { email?: string; admin?: boolean; days?: number }): string {
  const t = secret();
  const days = o.days ?? 7;
  if (!Number.isInteger(days) || days < 1 || days > 30) throw bad('an invitation lasts 1 to 30 days');
  app.db.run('INSERT INTO invites(hash, email, admin, created, expires) VALUES(?,?,?,?,?)', sha256hex(t), o.email ?? '', o.admin ? 1 : 0, app.now(), app.now() + days * 86_400);
  return t;
}

/** A reset an administrator starts. Returns the link only when it cannot be mailed to the user. */
export function adminReset(app: App, name: string, removeFactors: boolean): { link?: string; mailed: boolean } {
  const a = app.accountByName(name);
  if (!a) throw notFound('user');
  const mailed = !!app.mail && !!a.email && !!a.email_verified;
  const t = app.mailToken(a.id, 'reset', 1800, { removeFactors, mailed });
  const link = app.link('/reset', t);
  if (mailed) app.send(a.email, 'reset your password', `An administrator started a password reset for "${a.name}"${removeFactors ? ', which also removes your second factors' : ''}:\n\n${link}\n\nThe link works once, for 30 minutes.`);
  return mailed ? { mailed } : { link, mailed };
}

function target(c: Ctx) {
  const a = c.app.accountByName(str(c, 'name', 64));
  if (!a) throw notFound('user');
  return a;
}

function checkScopes(scopes: string[]): string[] {
  if (!scopes.length || scopes.some((s) => !SCOPE.test(s))) throw bad('scopes are short lower-case names such as repo:read');
  return scopes;
}

/** An audience or redirect address: an absolute URL without a fragment; `http` only for this machine or a custom scheme. */
function checkUrl(s: string, what: string): string {
  let u: URL;
  try { u = new URL(s); } catch { throw bad(`${what} must be an absolute URL`); }
  if (u.hash) throw bad(`${what} must not have a fragment`);
  if (u.username || u.password) throw bad(`${what} must not carry a user name or password`);
  if (u.protocol === 'http:' && !['localhost', '127.0.0.1', '[::1]'].includes(u.hostname)) throw bad(`${what} must use https (http only for this machine)`);
  if (['javascript:', 'data:', 'file:', 'vbscript:', 'blob:', 'about:', 'filesystem:'].includes(u.protocol)) throw bad(`${what} has a scheme that is not allowed`);
  return s;
}

function grantsOf(c: Ctx): Record<string, string[]> {
  const g = c.body.grants;
  if (!g || typeof g !== 'object' || Array.isArray(g)) throw bad('"grants" maps each audience to a list of scopes');
  const out: Record<string, string[]> = {};
  for (const [aud, scopes] of Object.entries(g as Record<string, unknown>)) {
    const known = c.app.db.get<{ scopes: string }>('SELECT scopes FROM audiences WHERE id = ?', aud);
    if (!known) throw bad(`no such audience: ${aud}`);
    if (!Array.isArray(scopes) || !scopes.length || scopes.some((s) => typeof s !== 'string' || !known.scopes.split(' ').includes(s))) throw bad(`choose scopes of ${aud} from: ${known.scopes}`);
    out[aud] = scopes as string[];
  }
  if (!Object.keys(out).length) throw bad('a service needs at least one audience');
  return out;
}

export const adminRoutes: Route[] = [
  {
    method: 'GET', path: '/api/v1/admin/users', auth: 'admin',
    handler: (c) => ({ users: c.app.db.all<Parameters<typeof publicAccount>[0]>('SELECT * FROM accounts ORDER BY name_lower').map(publicAccount) }),
  },
  {
    method: 'POST', path: '/api/v1/admin/users/disable', auth: 'admin-stepup',
    handler: (c) => {
      const a = target(c);
      const disabled = c.body.disabled !== false;
      if (disabled && lastAdmin(c.app, a)) throw conflict('the last administrator cannot be disabled');
      c.app.db.run('UPDATE accounts SET disabled = ? WHERE id = ?', disabled ? 1 : 0, a.id);
      if (disabled) revokeSessions(c.app, a.id);
      c.app.audit(c.account.id, disabled ? 'admin.disabled' : 'admin.enabled', a.name, c.ip);
      return { ok: true };
    },
  },
  {
    method: 'POST', path: '/api/v1/admin/users/role', auth: 'admin-stepup',
    handler: (c) => {
      const a = target(c);
      const role = str(c, 'role', 10);
      if (role !== 'admin' && role !== 'user') throw bad('a role is admin or user');
      if (role === 'user' && lastAdmin(c.app, a)) throw conflict('there must be an administrator');
      c.app.db.run('UPDATE accounts SET role = ? WHERE id = ?', role, a.id);
      c.app.audit(c.account.id, 'admin.role', a.name, c.ip, { role });
      return { ok: true };
    },
  },
  {
    method: 'POST', path: '/api/v1/admin/users/reset', auth: 'admin-stepup',
    handler: (c) => {
      const a = target(c);
      const removeFactors = c.body.removeFactors === true;
      const out = adminReset(c.app, a.name, removeFactors);
      // Whoever had access loses it now, not when the link is used.
      revokeSessions(c.app, a.id, a.id === c.account.id ? c.session.id : undefined);
      revokeGrants(c.app, a.id, true);
      c.app.audit(c.account.id, 'admin.reset', a.name, c.ip, { removeFactors });
      return out;
    },
  },
  {
    method: 'POST', path: '/api/v1/admin/invites', auth: 'admin-stepup',
    handler: (c) => {
      const email = checkEmail(str(c, 'email', 254, false), false);
      const t = createInvite(c.app, { email, admin: c.body.admin === true, days: Number(c.body.days ?? 7) });
      const link = c.app.link('/register', t);
      c.app.audit(c.account.id, 'admin.invite', email, c.ip, { admin: c.body.admin === true });
      if (email && c.app.mail) {
        c.app.send(email, 'you are invited', `Make your account:\n\n${link}`);
        return { mailed: true };
      }
      return { mailed: false, link };
    },
  },

  {
    method: 'GET', path: '/api/v1/admin/audiences', auth: 'admin',
    handler: (c) => ({ audiences: c.app.db.all<{ id: string; scopes: string; groups_claim: number; created: number }>('SELECT id, scopes, groups_claim, created FROM audiences ORDER BY id').map((a) => ({ id: a.id, scopes: a.scopes.split(' '), groups: !!a.groups_claim, created: a.created })) }),
  },
  {
    method: 'POST', path: '/api/v1/admin/audiences', auth: 'admin-stepup',
    handler: (c) => {
      const id = checkUrl(str(c, 'id', 300), 'an audience');
      if (id === c.app.config.issuer) throw bad('the issuer itself cannot be an audience');
      const scopes = checkScopes(strList(c, 'scopes'));
      const exists = c.app.db.get('SELECT 1 FROM audiences WHERE id = ?', id);
      // The introspection secret is shown once: when the audience is made, or when a new one is asked for.
      const fresh = !exists || c.body.rotateSecret === true ? secret('pvs_aud_') : '';
      if (!exists) c.app.db.run('INSERT INTO audiences(id, scopes, groups_claim, secret_hash, created) VALUES(?,?,?,?,?)', id, scopes.join(' '), c.body.groups === true ? 1 : 0, sha256hex(fresh), c.app.now());
      else {
        c.app.db.run('UPDATE audiences SET scopes = ?, groups_claim = ? WHERE id = ?', scopes.join(' '), c.body.groups === true ? 1 : 0, id);
        if (fresh) c.app.db.run('UPDATE audiences SET secret_hash = ? WHERE id = ?', sha256hex(fresh), id);
      }
      c.app.audit(c.account.id, 'admin.audience', id, c.ip, { scopes });
      return { id, ...(fresh ? { secret: fresh } : {}) };
    },
  },
  {
    method: 'POST', path: '/api/v1/admin/audiences/remove', auth: 'admin-stepup',
    handler: (c) => {
      const id = str(c, 'id', 300);
      if (c.app.db.run('DELETE FROM audiences WHERE id = ?', id) !== 1) throw notFound('audience');
      c.app.db.run('DELETE FROM api_tokens WHERE audience = ?', id);
      c.app.db.run('DELETE FROM devices WHERE audience = ?', id);
      c.app.audit(c.account.id, 'admin.audience-removed', id, c.ip);
      return { ok: true };
    },
  },

  {
    method: 'GET', path: '/api/v1/admin/clients', auth: 'admin',
    handler: (c) => ({
      clients: c.app.db.all<{ id: string; name: string; redirect_uris: string; audiences: string; scopes: string; secret_hash: string; alg: string; trusted: number }>('SELECT * FROM clients ORDER BY name')
        .map((x) => ({ id: x.id, name: x.name, redirectUris: JSON.parse(x.redirect_uris) as string[], audiences: JSON.parse(x.audiences) as string[], scopes: x.scopes.split(' '), confidential: !!x.secret_hash, alg: x.alg, trusted: !!x.trusted })),
    }),
  },
  {
    method: 'POST', path: '/api/v1/admin/clients', auth: 'admin-stepup',
    handler: (c) => {
      const name = str(c, 'name', 60);
      const redirects = strList(c, 'redirectUris', 10, 2000).map((r) => checkUrl(r, 'a redirect address'));
      if (!redirects.length) throw bad('give at least one redirect address');
      const audiences = strList(c, 'audiences', 10, 300);
      for (const a of audiences) if (!c.app.db.get('SELECT 1 FROM audiences WHERE id = ?', a)) throw bad(`no such audience: ${a}`);
      const scopes = checkScopes(strList(c, 'scopes'));
      const alg = str(c, 'alg', 20, false) || 'RS256';
      if (!['RS256', 'ES256', 'ML-DSA-65'].includes(alg)) throw bad('the signing algorithm is RS256, ES256 or ML-DSA-65');
      const id = newId();
      const s = c.body.confidential === true ? secret('pvc_') : '';
      c.app.db.run('INSERT INTO clients(id, name, redirect_uris, audiences, scopes, secret_hash, alg, trusted, created) VALUES(?,?,?,?,?,?,?,?,?)',
        id, name, JSON.stringify(redirects), JSON.stringify(audiences), scopes.join(' '), s ? sha256hex(s) : '', alg, c.body.trusted === true ? 1 : 0, c.app.now());
      c.app.audit(c.account.id, 'admin.client', name, c.ip);
      return { id, ...(s ? { secret: s } : {}) };
    },
  },
  {
    method: 'POST', path: '/api/v1/admin/clients/remove', auth: 'admin-stepup',
    handler: (c) => {
      if (c.app.db.run('DELETE FROM clients WHERE id = ?', str(c, 'id', 64)) !== 1) throw notFound('application');
      c.app.audit(c.account.id, 'admin.client-removed', '', c.ip);
      return { ok: true };
    },
  },

  {
    method: 'GET', path: '/api/v1/admin/services', auth: 'admin',
    handler: (c) => ({
      services: c.app.db.all<{ id: string; name: string; fingerprint: string; grants: string; disabled: number; created: number; last_used: number | null }>('SELECT id, name, fingerprint, grants, disabled, created, last_used FROM services ORDER BY name')
        .map((s) => ({ ...s, grants: JSON.parse(s.grants) as Record<string, string[]>, disabled: !!s.disabled })),
    }),
  },
  {
    method: 'POST', path: '/api/v1/admin/services', auth: 'admin-stepup',
    handler: (c) => {
      const name = checkName(str(c, 'name', 64));
      if (c.app.db.get('SELECT 1 FROM services WHERE name = ?', name)) throw conflict('that name is taken');
      const ed = str(c, 'ed25519', 64), ml = str(c, 'mldsa65', 3000);
      let fp: string;
      try {
        const keys = { ed: unb64url(ed), ml: unb64url(ml) };
        if (keys.ed.length !== 32 || keys.ml.length !== 1952) throw new Error('size');
        fp = fingerprint(keys);
      } catch {
        throw bad('not a PEVV ID public key pair');
      }
      const grants = grantsOf(c);
      const id = newId();
      c.app.db.run('INSERT INTO services(id, name, ed, ml, fingerprint, grants, created) VALUES(?,?,?,?,?,?,?)', id, name, ed, ml, fp, JSON.stringify(grants), c.app.now());
      c.app.audit(c.account.id, 'admin.service', name, c.ip, { fingerprint: fp });
      return { id, fingerprint: fp };
    },
  },
  {
    method: 'POST', path: '/api/v1/admin/services/remove', auth: 'admin-stepup',
    handler: (c) => {
      if (c.app.db.run('DELETE FROM services WHERE id = ?', str(c, 'id', 64)) !== 1) throw notFound('service');
      c.app.audit(c.account.id, 'admin.service-removed', '', c.ip);
      return { ok: true };
    },
  },

  {
    method: 'GET', path: '/api/v1/admin/audit', auth: 'admin',
    handler: (c) => ({
      events: c.app.db.all('SELECT l.id, l.ts, COALESCE(a.name, l.actor) AS actor, l.action, l.target, l.ip, l.detail FROM audit l LEFT JOIN accounts a ON a.id = l.actor ORDER BY l.id DESC LIMIT 200'),
    }),
  },
];
