/**
 * The account API: registration, sign-in, factors, recovery, tokens, devices, organisations and administration.
 *
 * In a page served by the server, `mode: 'cookie'` (the browser holds the session). In a program, `mode: 'bearer'`: the
 * session token is kept in memory in this object only. The password is used here to run OPAQUE and is never sent.
 */
import { client as opaque, ready } from '@serenity-kit/opaque';
import { PROTOCOL, type OrgClaim } from '../shared/protocol';
import { IdError, readReply, type Fetch } from './http';

export const KEY_STRETCHING = 'memory-constrained';

export interface Factors { totp: boolean; passkeys: number; recoveryLeft: number }
export interface PublicAccount { id: string; name: string; email: string; emailVerified: boolean; displayName: string; role: 'user' | 'admin'; disabled: boolean; created: number }
export interface SignedIn { state: 'full' | 'mfa'; account: PublicAccount; factors: Factors }
export interface SessionInfo { state: 'full' | 'mfa'; account: PublicAccount; factors: Factors; steppedUp: boolean; expires: number }
export interface Challenge { challengeId: string; options: unknown }
/** Runs the browser's WebAuthn ceremony, e.g. `startAuthentication` of `@simplewebauthn/browser`. */
export type Ceremony = (options: unknown) => Promise<unknown>;
/** A second factor offered to finish a recovery. */
export type FactorProof = { code: string } | { recoveryCode: string } | { webauthn: Ceremony };

export interface AccountClientOptions {
  /** The server's address; empty in a page the server itself served. */
  baseUrl?: string;
  fetch?: Fetch;
  mode?: 'cookie' | 'bearer';
}

export class AccountClient {
  private readonly base: string;
  private readonly send: Fetch;
  readonly mode: 'cookie' | 'bearer';
  private token = '';

  constructor(o: AccountClientOptions = {}) {
    this.base = (o.baseUrl ?? '').replace(/\/+$/, '');
    this.send = o.fetch ?? ((url, init) => fetch(url, init));
    this.mode = o.mode ?? 'cookie';
  }

  /** `method path` with a JSON body. Public so a caller can reach a route this class has no wrapper for. */
  async call<T = Record<string, unknown>>(method: 'GET' | 'POST' | 'DELETE', path: string, body?: Record<string, unknown>): Promise<T> {
    const headers: Record<string, string> = { 'pevv-protocol': PROTOCOL };
    if (body) headers['content-type'] = 'application/json';
    if (this.token) headers.authorization = `Bearer ${this.token}`;
    const r = await this.send(`${this.base}${path}`, {
      method, headers,
      ...(body ? { body: JSON.stringify(body) } : {}),
      credentials: this.mode === 'cookie' ? 'same-origin' : 'omit',
      redirect: 'error',
    });
    const out = await readReply<T>(r);
    const t = (out as { token?: unknown }).token;
    // `POST /tokens` answers with an API token, which is the caller's; a `pvs_` token is this client's session.
    if (this.mode === 'bearer' && typeof t === 'string' && t.startsWith('pvs_')) this.token = t;
    return out;
  }

  private post<T = Record<string, unknown>>(path: string, body: Record<string, unknown> = {}): Promise<T> {
    return this.call<T>('POST', `/api/v1${path}`, body);
  }

  private get<T = Record<string, unknown>>(path: string): Promise<T> {
    return this.call<T>('GET', `/api/v1${path}`);
  }

  private get wantToken(): { token?: true } {
    return this.mode === 'bearer' ? { token: true } : {};
  }

  // ---- registration and sign-in ----

  discovery() { return this.call<{ issuer: string; registration: 'invite' | 'open' | 'closed'; mail: boolean; deviceCodeFlow: boolean; appName: string }>('GET', '/.well-known/pevv-id'); }
  session() { return this.get<SessionInfo>('/session'); }

  /** Run OPAQUE registration against `startPath`; returns the record to store and the start reply. */
  private async record<T extends { response: string }>(password: string, startPath: string, extra: Record<string, unknown>): Promise<{ record: string; reply: T }> {
    await ready;
    const start = opaque.startRegistration({ password });
    const reply = await this.post<T>(startPath, { ...extra, request: start.registrationRequest });
    const { registrationRecord } = opaque.finishRegistration({
      password, clientRegistrationState: start.clientRegistrationState, registrationResponse: reply.response, keyStretching: KEY_STRETCHING,
    });
    return { record: registrationRecord, reply };
  }

  async register(o: { name: string; email?: string; password: string; invite?: string; displayName?: string }): Promise<{ account: PublicAccount; verifyEmail: boolean }> {
    const who = { name: o.name, ...(o.invite ? { invite: o.invite } : {}) };
    const { record } = await this.record(o.password, '/register/start', who);
    return this.post('/register/finish', { ...who, record, email: o.email ?? '', displayName: o.displayName ?? '' });
  }

  /** The OPAQUE exchange shared by sign-in and step-up. A wrong password is found here, on the client. */
  private async prove<T>(password: string, startPath: string, finishPath: string, extra: Record<string, unknown>): Promise<T> {
    await ready;
    const start = opaque.startLogin({ password });
    const reply = await this.post<{ attempt: string; response: string }>(startPath, { ...extra, request: start.startLoginRequest });
    const done = opaque.finishLogin({ password, clientLoginState: start.clientLoginState, loginResponse: reply.response, keyStretching: KEY_STRETCHING });
    if (!done) throw new IdError(401, 'credentials', 'the name or password is wrong');
    return this.post<T>(finishPath, { attempt: reply.attempt, finish: done.finishLoginRequest, ...this.wantToken });
  }

  login(name: string, password: string): Promise<SignedIn> {
    return this.prove<SignedIn>(password, '/login/start', '/login/finish', { name });
  }

  /** Sign in with a passkey alone (no name, no password). */
  async loginPasskey(ceremony: Ceremony): Promise<SignedIn> {
    const c = await this.post<Challenge>('/login/passkey/options');
    return this.post<SignedIn>('/login/passkey/finish', { challengeId: c.challengeId, response: await ceremony(c.options), ...this.wantToken });
  }

  async logout(): Promise<void> {
    await this.post('/logout');
    this.token = '';
  }

  // ---- second factors and step-up ----

  totp(code: string) { return this.post<SignedIn>('/mfa/totp', { code }); }
  recoveryCode(recoveryCode: string) { return this.post<SignedIn>('/mfa/recovery', { recoveryCode }); }
  async securityKey(ceremony: Ceremony): Promise<SignedIn> {
    const c = await this.post<Challenge>('/mfa/webauthn/options');
    return this.post<SignedIn>('/mfa/webauthn/finish', { challengeId: c.challengeId, response: await ceremony(c.options) });
  }
  /** Step-up for an account with no second factor. With one, use `totp`, `securityKey` or `recoveryCode`. */
  stepUpPassword(password: string): Promise<SignedIn> {
    return this.prove<SignedIn>(password, '/step-up/password/start', '/step-up/password/finish', {});
  }

  factors() { return this.get<Factors & { keys: { id: string; name: string; created: number; lastUsed: number | null; synced: boolean }[] }>('/factors'); }
  totpBegin() { return this.post<{ secret: string; uri: string }>('/factors/totp/begin'); }
  totpConfirm(code: string) { return this.post<{ recoveryCodes?: string[] }>('/factors/totp/confirm', { code }); }
  totpRemove() { return this.post('/factors/totp/remove'); }
  async addSecurityKey(name: string, ceremony: Ceremony): Promise<{ recoveryCodes?: string[] }> {
    const c = await this.post<Challenge>('/factors/passkey/options');
    return this.post('/factors/passkey/register', { challengeId: c.challengeId, response: await ceremony(c.options), name });
  }
  removeSecurityKey(id: string) { return this.post('/factors/passkey/remove', { id }); }
  regenerateRecoveryCodes() { return this.post<{ recoveryCodes: string[] }>('/factors/recovery/regenerate'); }

  // ---- email and recovery ----

  verifyEmail(token: string) { return this.post('/email/verify', { token }); }
  requestRecovery(login: string) { return this.post('/recovery/request', { login }); }
  requestDeviceLink(name: string) { return this.post('/device-link/request', { name }); }
  acceptDeviceLink(token: string) { return this.post('/device-link/accept', { token }); }

  /** A mailed (or administrator's) reset link: set the new password, proving a second factor if the account has one. */
  async recover(token: string, password: string, proof?: FactorProof): Promise<void> {
    const { record, reply } = await this.record<{ response: string; needsFactor: boolean }>(password, '/recovery/start', { token });
    const extra: Record<string, unknown> = {};
    if (reply.needsFactor) {
      if (!proof) throw new IdError(401, 'second-factor', 'your second factor is needed to finish');
      if ('webauthn' in proof) {
        const c = await this.post<Challenge>('/recovery/webauthn', { token });
        extra.challengeId = c.challengeId;
        extra.response = await proof.webauthn(c.options);
      } else Object.assign(extra, proof);
    }
    await this.post('/recovery/finish', { token, record, ...extra });
  }

  /** What a reset link needs, without using it up. */
  async recoveryInfo(token: string): Promise<{ name: string; needsFactor: boolean; factors: Factors }> {
    await ready;
    return this.post('/recovery/start', { token, request: opaque.startRegistration({ password: 'unused' }).registrationRequest });
  }

  // ---- own account ----

  setDisplayName(displayName: string) { return this.post<PublicAccount>('/account', { displayName }); }
  setEmail(email: string) { return this.post<{ verifyEmail: boolean }>('/email', { email }); }
  async changePassword(password: string, revokeDevices = false): Promise<void> {
    const { record } = await this.record(password, '/password/start', {});
    await this.post('/password/finish', { record, revokeDevices });
  }
  deleteAccount() { return this.call('DELETE', '/api/v1/account'); }
  sessions() { return this.get<{ sessions: { id: string; created: number; last_used: number; expires: number; ip: string; agent: string; current: boolean }[] }>('/sessions'); }
  revokeSession(id: string) { return this.post('/sessions/revoke', { id }); }
  apiTokens() {
    return this.get<{ tokens: { id: string; name: string; audience: string; scopes: string[]; created: number; expires: number; last_used: number | null }[]; audiences: { id: string; scopes: string[] }[] }>('/tokens');
  }
  createApiToken(o: { name: string; audience: string; scopes: string[]; days?: number }) { return this.post<{ token: string }>('/tokens', o); }
  revokeApiToken(id: string) { return this.post('/tokens/revoke', { id }); }
  activity() { return this.get<{ events: { ts: number; action: string; target: string; ip: string }[] }>('/audit'); }
  consents() { return this.get<{ apps: { clientId: string; name: string; scopes: string }[] }>('/consents'); }
  revokeConsent(clientId: string) { return this.post('/consents/revoke', { clientId }); }

  // ---- devices and sign-in of other applications ----

  devices() { return this.get<{ devices: { id: string; name: string; fingerprint: string; audience: string; scopes: string[]; created: number; last_used: number; expires: number }[] }>('/devices'); }
  pendingDevice(o: { request?: string; userCode?: string }) {
    return this.post<{ id: string; name: string; audience: string; scopes: string[]; fingerprint: string; ip: string; ageSeconds: number; loopback: boolean }>('/devices/pending', o);
  }
  approveDevice(o: { request?: string; userCode?: string; approve: boolean }) { return this.post<{ redirect?: string }>('/devices/approve', o); }
  revokeDevice(id: string) { return this.post('/devices/revoke', { id }); }
  authorizeInfo(params: Record<string, string>) {
    return this.post<{ redirect?: string; client?: { id: string; name: string }; scopes?: string[]; resource?: string; consentNeeded?: boolean }>('/authorize', params);
  }
  authorizeDecide(params: Record<string, string>, allow: boolean) { return this.post<{ redirect: string }>('/authorize/decide', { ...params, allow }); }

  // ---- organisations ----

  orgs() { return this.get<{ orgs: { id: string; name: string; role: OrgClaim['role'] }[] }>('/orgs'); }
  createOrg(name: string) { return this.post<{ id: string; name: string }>('/orgs', { name }); }
  org(name: string) {
    return this.get<{ id: string; name: string; role: OrgClaim['role'] | 'none'; members: { name: string; role: OrgClaim['role'] }[]; teams: { name: string; members: string[] }[] }>(`/orgs/${encodeURIComponent(name)}`);
  }
  deleteOrg(name: string) { return this.call('DELETE', `/api/v1/orgs/${encodeURIComponent(name)}`); }
  /** An empty `role` removes the member. */
  setOrgMember(org: string, user: string, role: OrgClaim['role'] | '') { return this.post(`/orgs/${encodeURIComponent(org)}/members`, { user, role }); }
  setTeam(org: string, team: string, remove = false) { return this.post(`/orgs/${encodeURIComponent(org)}/teams`, { team, delete: remove }); }
  setTeamMember(org: string, team: string, user: string, add: boolean) { return this.post(`/orgs/${encodeURIComponent(org)}/teams/${encodeURIComponent(team)}/members`, { user, add }); }

  // ---- administration ----

  readonly admin = {
    users: () => this.get<{ users: PublicAccount[] }>('/admin/users'),
    setDisabled: (name: string, disabled: boolean) => this.post('/admin/users/disable', { name, disabled }),
    setRole: (name: string, role: 'user' | 'admin') => this.post('/admin/users/role', { name, role }),
    reset: (name: string, removeFactors: boolean) => this.post<{ mailed: boolean; link?: string }>('/admin/users/reset', { name, removeFactors }),
    invite: (o: { email?: string; admin?: boolean; days?: number }) => this.post<{ mailed: boolean; link?: string }>('/admin/invites', o),
    audiences: () => this.get<{ audiences: { id: string; scopes: string[]; groups: boolean; created: number }[] }>('/admin/audiences'),
    saveAudience: (o: { id: string; scopes: string[]; groups?: boolean; rotateSecret?: boolean }) => this.post<{ id: string; secret?: string }>('/admin/audiences', o),
    removeAudience: (id: string) => this.post('/admin/audiences/remove', { id }),
    clients: () => this.get<{ clients: { id: string; name: string; redirectUris: string[]; audiences: string[]; scopes: string[]; confidential: boolean; alg: string; trusted: boolean }[] }>('/admin/clients'),
    addClient: (o: { name: string; redirectUris: string[]; audiences?: string[]; scopes: string[]; confidential?: boolean; alg?: 'RS256' | 'ES256' | 'ML-DSA-65'; trusted?: boolean }) => this.post<{ id: string; secret?: string }>('/admin/clients', o),
    removeClient: (id: string) => this.post('/admin/clients/remove', { id }),
    services: () => this.get<{ services: { id: string; name: string; fingerprint: string; grants: Record<string, string[]>; disabled: boolean; created: number; last_used: number | null }[] }>('/admin/services'),
    addService: (o: { name: string; ed25519: string; mldsa65: string; grants: Record<string, string[]> }) => this.post<{ id: string; fingerprint: string }>('/admin/services', o),
    removeService: (id: string) => this.post('/admin/services/remove', { id }),
    audit: () => this.get<{ events: { id: number; ts: number; actor: string; action: string; target: string; ip: string; detail: string }[] }>('/admin/audit'),
  };
}
