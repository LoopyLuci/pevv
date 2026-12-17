/** Server settings. `config.json` in the data folder; command-line options win. */
import { bad } from './errors';

export interface MailConfig {
  /** `none`: no mail; `file`: write `.eml` files to `dir`; `smtp`: deliver through `url` (keep it out of the command line). */
  transport: 'none' | 'file' | 'smtp';
  dir?: string;
  url?: string;
  from?: string;
}

export interface Config {
  /** The public origin, e.g. `https://id.example.com`. Links, the WebAuthn origin and every token use it. */
  issuer: string;
  /** Shown in authenticator apps and passkey prompts. */
  appName: string;
  listen: string;
  registration: 'invite' | 'open' | 'closed';
  /** Allow the typed-code enrolment flow (it can be phished; loopback enrolment cannot). */
  deviceCodeFlow: boolean;
  tlsCert?: string;
  tlsKey?: string;
  behindProxy: boolean;
  trustedProxy?: string;
  /** Accept TLS clients without a hybrid post-quantum group. Off by default. */
  allowClassicalTls: boolean;
  mail: MailConfig;
}

export const defaultConfig = (issuer: string): Config => ({
  issuer: checkIssuer(issuer),
  appName: 'PEVV ID',
  listen: '127.0.0.1:8470',
  registration: 'invite',
  deviceCodeFlow: true,
  behindProxy: false,
  allowClassicalTls: false,
  mail: { transport: 'none' },
});

export const isLoopbackHost = (h: string): boolean => h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h === '::1';

/** The issuer is an origin: no path, no query; `http` only for this machine. */
export function checkIssuer(s: string): string {
  let u: URL;
  try { u = new URL(s); } catch { throw bad('the issuer is not a URL'); }
  if (u.origin !== s.replace(/\/$/, '')) throw bad('the issuer must be an origin such as https://id.example.com, without a path');
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && isLoopbackHost(u.hostname))) throw bad('the issuer must be https (plain http only for localhost)');
  return u.origin;
}
