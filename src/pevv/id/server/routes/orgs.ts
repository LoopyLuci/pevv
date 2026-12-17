/** Organisations and teams. PEVV ID only says who is in a group; what a group may do is the resource server's decision. */
import { checkName, nameTaken } from '../accounts';
import type { OrgClaim } from '../../shared/protocol';
import { bad, conflict, forbidden, notFound } from '../errors';
import { str, type Ctx, type Route } from '../http';
import { newId } from '../suite';

interface Org { id: string; name: string; created: number }

/** The organisation and the caller's role in it. A stranger gets the same answer as for no organisation. */
function orgFor(c: Ctx, need: 'member' | 'admin' | 'owner'): { org: Org; role: OrgClaim['role'] | 'none' } {
  const org = c.app.db.get<Org>('SELECT * FROM orgs WHERE name_lower = ?', c.params.org!.toLowerCase());
  const role = (org && c.app.db.get<{ role: OrgClaim['role'] }>('SELECT role FROM org_members WHERE org_id = ? AND account_id = ?', org.id, c.account.id)?.role) || 'none';
  const siteAdmin = c.account.role === 'admin';
  if (!org || (role === 'none' && !siteAdmin)) throw notFound('organisation');
  if (!siteAdmin && need === 'admin' && role === 'member') throw forbidden('only an owner or admin of the organisation can do this');
  if (!siteAdmin && need === 'owner' && role !== 'owner') throw forbidden('only an owner of the organisation can do this');
  return { org, role };
}

function accountNamed(c: Ctx) {
  const a = c.app.accountByName(str(c, 'user', 64));
  if (!a) throw notFound('user');
  return a;
}

export const orgRoutes: Route[] = [
  {
    method: 'GET', path: '/api/v1/orgs', auth: 'full',
    handler: (c) => ({ orgs: c.app.db.all('SELECT o.id, o.name, m.role FROM orgs o JOIN org_members m ON m.org_id = o.id WHERE m.account_id = ? ORDER BY o.name', c.account.id) }),
  },
  {
    method: 'POST', path: '/api/v1/orgs', auth: 'full',
    handler: (c) => {
      const name = checkName(str(c, 'name', 64));
      if (nameTaken(c.app, name)) throw conflict('that name is taken', 'name-taken');
      const id = newId();
      c.app.db.tx(() => {
        c.app.db.run('INSERT INTO orgs(id, name, name_lower, created) VALUES(?,?,?,?)', id, name, name.toLowerCase(), c.app.now());
        c.app.db.run("INSERT INTO org_members(org_id, account_id, role) VALUES(?,?,'owner')", id, c.account.id);
      });
      c.app.audit(c.account.id, 'org.created', name, c.ip);
      return { id, name };
    },
  },
  {
    method: 'GET', path: '/api/v1/orgs/:org', auth: 'full',
    handler: (c) => {
      const { org, role } = orgFor(c, 'member');
      return {
        id: org.id, name: org.name, role,
        members: c.app.db.all('SELECT a.name, m.role FROM org_members m JOIN accounts a ON a.id = m.account_id WHERE m.org_id = ? ORDER BY a.name_lower', org.id),
        teams: c.app.db.all<{ id: string; name: string }>('SELECT id, name FROM teams WHERE org_id = ? ORDER BY name_lower', org.id).map((t) => ({
          name: t.name,
          members: c.app.db.all<{ name: string }>('SELECT a.name FROM team_members m JOIN accounts a ON a.id = m.account_id WHERE m.team_id = ? ORDER BY a.name_lower', t.id).map((m) => m.name),
        })),
      };
    },
  },
  {
    method: 'DELETE', path: '/api/v1/orgs/:org', auth: 'stepup',
    handler: (c) => {
      const { org } = orgFor(c, 'owner');
      c.app.db.tx(() => {
        c.app.db.run('INSERT OR IGNORE INTO retired_names(name_lower) VALUES(?)', org.name.toLowerCase());
        c.app.db.run('DELETE FROM orgs WHERE id = ?', org.id);
      });
      c.app.audit(c.account.id, 'org.deleted', org.name, c.ip);
      return { ok: true };
    },
  },
  {
    method: 'POST', path: '/api/v1/orgs/:org/members', auth: 'stepup',
    handler: (c) => {
      const { org, role } = orgFor(c, 'admin');
      const a = accountNamed(c);
      const next = str(c, 'role', 10, false);
      if (next && !['owner', 'admin', 'member'].includes(next)) throw bad('a role is owner, admin or member');
      const have = c.app.db.get<{ role: string }>('SELECT role FROM org_members WHERE org_id = ? AND account_id = ?', org.id, a.id)?.role;
      if ((next === 'owner' || have === 'owner') && role !== 'owner' && c.account.role !== 'admin') throw forbidden('only an owner can change owners');
      if (have === 'owner' && next !== 'owner' && c.app.db.get<{ n: number }>("SELECT COUNT(*) AS n FROM org_members WHERE org_id = ? AND role = 'owner'", org.id)!.n <= 1) {
        throw conflict('an organisation needs an owner');
      }
      if (!next) {
        c.app.db.run('DELETE FROM org_members WHERE org_id = ? AND account_id = ?', org.id, a.id);
        c.app.db.run('DELETE FROM team_members WHERE account_id = ? AND team_id IN (SELECT id FROM teams WHERE org_id = ?)', a.id, org.id);
      } else {
        c.app.db.run('INSERT INTO org_members(org_id, account_id, role) VALUES(?,?,?) ON CONFLICT(org_id, account_id) DO UPDATE SET role = excluded.role', org.id, a.id, next);
      }
      c.app.audit(c.account.id, 'org.member', org.name, c.ip, { user: a.name, role: next || 'removed' });
      return { ok: true };
    },
  },
  {
    method: 'POST', path: '/api/v1/orgs/:org/teams', auth: 'stepup',
    handler: (c) => {
      const { org } = orgFor(c, 'admin');
      const team = checkName(str(c, 'team', 64));
      if (c.body.delete === true) c.app.db.run('DELETE FROM teams WHERE org_id = ? AND name_lower = ?', org.id, team.toLowerCase());
      else c.app.db.run('INSERT OR IGNORE INTO teams(id, org_id, name, name_lower) VALUES(?,?,?,?)', newId(), org.id, team, team.toLowerCase());
      c.app.audit(c.account.id, c.body.delete === true ? 'team.deleted' : 'team.saved', `${org.name}/${team}`, c.ip);
      return { ok: true };
    },
  },
  {
    method: 'POST', path: '/api/v1/orgs/:org/teams/:team/members', auth: 'stepup',
    handler: (c) => {
      const { org } = orgFor(c, 'admin');
      const team = c.app.db.get<{ id: string }>('SELECT id FROM teams WHERE org_id = ? AND name_lower = ?', org.id, c.params.team!.toLowerCase());
      if (!team) throw notFound('team');
      const a = accountNamed(c);
      if (c.body.add === false) c.app.db.run('DELETE FROM team_members WHERE team_id = ? AND account_id = ?', team.id, a.id);
      else {
        if (!c.app.db.get('SELECT 1 FROM org_members WHERE org_id = ? AND account_id = ?', org.id, a.id)) throw bad('add them to the organisation first');
        c.app.db.run('INSERT OR IGNORE INTO team_members(team_id, account_id) VALUES(?,?)', team.id, a.id);
      }
      c.app.audit(c.account.id, 'team.member', `${org.name}/${c.params.team}`, c.ip, { user: a.name, add: c.body.add !== false });
      return { ok: true };
    },
  },
];
