/** Second factors: authenticator codes, WebAuthn authenticators, recovery codes. */
import {
  generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse,
  type AuthenticationResponseJSON, type RegistrationResponseJSON,
} from '@simplewebauthn/server';
import { base32Decode, base32Encode } from '../../bytes';
import { newRecoveryCode, normalizeCode } from '../../recovery';
import { verifyTotp } from '../../totp';
import type { Account, App } from './app';
import { bad, unauthorized } from './errors';
import { FACTOR } from './limits';
import { newId, random, sha256hex } from './suite';

// COSE: ML-DSA-65, EdDSA, ES256, RS256. Authenticators on sale today answer with EdDSA or ES256.
export const WEBAUTHN_ALGS = [-49, -8, -7, -257];
const CHALLENGE_TTL = 300;

export const rpId = (app: App): string => new URL(app.config.issuer).hostname;

export function saveChallenge(app: App, kind: string, accountId: string, data: unknown, ttl = CHALLENGE_TTL): string {
  const id = newId();
  app.db.run('INSERT INTO challenges(id, kind, account_id, data, expires) VALUES(?,?,?,?,?)', id, kind, accountId, JSON.stringify(data), app.now() + ttl);
  return id;
}

/** A challenge is spent the moment it is read, whatever happens next. */
export function takeChallenge<T>(app: App, id: string, kind: string): { accountId: string; data: T } {
  const r = app.db.get<{ account_id: string; data: string }>('DELETE FROM challenges WHERE id = ? AND kind = ? AND expires > ? RETURNING account_id, data', id, kind, app.now());
  if (!r) throw unauthorized('that sign-in step has expired; start again', 'expired');
  return { accountId: r.account_id, data: JSON.parse(r.data) as T };
}

// ---- TOTP ----

export function newTotpSeed(app: App, a: Account): { secret: string; uri: string } {
  const secret = base32Encode(random(20));
  app.db.run('UPDATE accounts SET totp_secret = ?, totp_confirmed = 0, totp_last_step = 0 WHERE id = ?', app.sealField('accounts', 'totp_secret', a.id, secret), a.id);
  const issuer = encodeURIComponent(app.config.appName);
  return { secret, uri: `otpauth://totp/${issuer}:${encodeURIComponent(a.name)}?secret=${secret}&issuer=${issuer}` };
}

/** Accept a code once: the step it belongs to is remembered and never accepted again. */
export async function checkTotp(app: App, a: Account, code: string): Promise<boolean> {
  if (!a.totp_secret) return false;
  const secret = app.openField('accounts', 'totp_secret', a.id, a.totp_secret);
  base32Decode(secret);
  const step = await verifyTotp({ secret }, code, app.now() * 1000, 1, a.totp_last_step || null);
  if (step === null) return false;
  // Two requests with the same code: only the one that moves the step forward wins.
  return app.db.run('UPDATE accounts SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?', step, a.id, step) === 1;
}

// ---- recovery codes ----

const codeDigest = (accountId: string, code: string): string => sha256hex(`pevv-id/1/recovery:${accountId}:${normalizeCode(code)}`);

export function newRecoveryCodes(app: App, accountId: string): string[] {
  const codes = Array.from({ length: 10 }, () => newRecoveryCode());
  app.db.tx(() => {
    app.db.run('DELETE FROM recovery_codes WHERE account_id = ?', accountId);
    for (const c of codes) app.db.run('INSERT INTO recovery_codes(account_id, hash) VALUES(?,?)', accountId, codeDigest(accountId, c));
  });
  return codes;
}

export function spendRecoveryCode(app: App, a: Account, code: string): boolean {
  return app.db.run('DELETE FROM recovery_codes WHERE account_id = ? AND hash = ?', a.id, codeDigest(a.id, code)) === 1;
}

// ---- WebAuthn ----

interface PasskeyRow { id: string; account_id: string; public_key: Uint8Array; counter: number; transports: string; name: string }

export function passkeysOf(app: App, accountId: string): PasskeyRow[] {
  return app.db.all<PasskeyRow>('SELECT * FROM passkeys WHERE account_id = ? ORDER BY created', accountId);
}

export async function registrationOptions(app: App, a: Account, challengeKindData: Record<string, unknown>): Promise<{ challengeId: string; options: unknown }> {
  const options = await generateRegistrationOptions({
    rpName: app.config.appName,
    rpID: rpId(app),
    userName: a.name,
    userID: new TextEncoder().encode(a.id),
    userDisplayName: a.display_name || a.name,
    attestationType: 'none',
    excludeCredentials: passkeysOf(app, a.id).map((p) => ({ id: p.id })),
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
    supportedAlgorithmIDs: WEBAUTHN_ALGS,
  });
  const challengeId = saveChallenge(app, 'wa-register', a.id, { challenge: options.challenge, ...challengeKindData });
  return { challengeId, options };
}

export async function register(app: App, a: Account, challengeId: string, response: unknown, name: string, sessionId: string): Promise<void> {
  const c = takeChallenge<{ challenge: string; sessionId: string }>(app, challengeId, 'wa-register');
  if (c.accountId !== a.id || c.data.sessionId !== sessionId) throw unauthorized('that sign-in step belongs to another session', 'expired');
  let v;
  try {
    v = await verifyRegistrationResponse({
      response: response as RegistrationResponseJSON,
      expectedChallenge: c.data.challenge,
      expectedOrigin: app.config.issuer,
      expectedRPID: rpId(app),
      requireUserVerification: false,
      supportedAlgorithmIDs: WEBAUTHN_ALGS,
    });
  } catch {
    throw bad('the authenticator answer does not check out', 'webauthn');
  }
  if (!v.verified || !v.registrationInfo) throw bad('the authenticator answer does not check out', 'webauthn');
  const { credential, credentialBackedUp } = v.registrationInfo;
  if (app.db.get('SELECT 1 FROM passkeys WHERE id = ?', credential.id)) throw bad('that authenticator is registered already', 'webauthn');
  app.db.run('INSERT INTO passkeys(id, account_id, public_key, counter, transports, name, created, backed_up) VALUES(?,?,?,?,?,?,?,?)',
    credential.id, a.id, credential.publicKey, credential.counter, JSON.stringify(credential.transports ?? []), name, app.now(), credentialBackedUp ? 1 : 0);
}

/** `accountId` empty: a discoverable credential names the account (sign-in without a password). */
export async function assertionOptions(app: App, accountId: string, kind: string, data: Record<string, unknown> = {}): Promise<{ challengeId: string; options: unknown }> {
  const options = await generateAuthenticationOptions({
    rpID: rpId(app),
    userVerification: accountId ? 'preferred' : 'required',
    allowCredentials: accountId ? passkeysOf(app, accountId).map((p) => ({ id: p.id, transports: JSON.parse(p.transports) as [] })) : [],
  });
  return { challengeId: saveChallenge(app, kind, accountId, { challenge: options.challenge, ...data }), options };
}

/** Verify an assertion against a stored challenge and return the account id it proves. */
export async function assertPasskey(app: App, challengeId: string, kind: string, response: unknown, requireUv: boolean, expect: Record<string, string> = {}): Promise<string> {
  const c = takeChallenge<{ challenge: string } & Record<string, string>>(app, challengeId, kind);
  for (const [k, v] of Object.entries(expect)) if (c.data[k] !== v) throw unauthorized('that sign-in step belongs to another attempt', 'expired');
  const res = response as AuthenticationResponseJSON;
  const row = typeof res?.id === 'string' ? app.db.get<PasskeyRow>('SELECT * FROM passkeys WHERE id = ?', res.id) : undefined;
  const fail = () => unauthorized('the authenticator answer does not check out', 'webauthn');
  if (!row || (c.accountId && row.account_id !== c.accountId)) throw fail();
  let v;
  try {
    v = await verifyAuthenticationResponse({
      response: res,
      expectedChallenge: c.data.challenge,
      expectedOrigin: app.config.issuer,
      expectedRPID: rpId(app),
      credential: { id: row.id, publicKey: new Uint8Array(row.public_key), counter: row.counter, transports: JSON.parse(row.transports) as [] },
      requireUserVerification: requireUv,
    });
  } catch {
    // Includes a signature counter that went backwards, which can mean a cloned authenticator.
    app.audit(row.account_id, 'passkey.rejected', row.name);
    throw fail();
  }
  if (!v.verified) throw fail();
  app.db.run('UPDATE passkeys SET counter = ?, last_used = ? WHERE id = ?', v.authenticationInfo.newCounter, app.now(), row.id);
  return row.account_id;
}

/** One second-factor proof, counted against the account's limit. */
export async function proveFactor(app: App, a: Account, proof: { code?: string; recoveryCode?: string; webauthn?: { challengeId: string; response: unknown; kind: string; expect: Record<string, string> } }): Promise<string> {
  const key = `mfa:${a.id}`;
  app.limits.check(key, app.now());
  app.limits.hit(key, FACTOR, app.now());
  let amr = '';
  if (proof.code) {
    if (a.totp_confirmed && (await checkTotp(app, a, proof.code))) amr = 'otp mfa';
  } else if (proof.recoveryCode) {
    if (spendRecoveryCode(app, a, proof.recoveryCode)) amr = 'recovery mfa';
  } else if (proof.webauthn) {
    const w = proof.webauthn;
    if ((await assertPasskey(app, w.challengeId, w.kind, w.response, false, w.expect)) === a.id) amr = 'hwk mfa';
  }
  if (!amr) {
    app.audit(a.id, 'factor.failed');
    throw unauthorized('the second factor is wrong or was used already', 'bad-factor');
  }
  app.limits.clear(key);
  return amr;
}
