/**
 * The PEVV ID TypeScript client (protocol `pevv-id/1`). Other projects copy `dist-id/pevv-id-client.mjs`
 * (`npm run build:id`) or vendor this folder with `../shared` and `../../bytes.ts`.
 */
export * from './account';
export * from './machine';
export * from './resource';
export { IdError, normalIssuer, type Fetch } from './http';
export { PROTOCOL, SUITE, type AccessClaims, type OrgClaim } from '../shared/protocol';
export type { PrivateKeys } from '../shared/signed';
