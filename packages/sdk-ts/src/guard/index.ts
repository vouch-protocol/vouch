/**
 * The receiving side: one guard engine and thin adapters (plain handlers, the
 * web-standard Request). The MCP adapter is the separate package
 * `@vouch-protocol-official/mcp-guard`.
 */

export {
  Guard,
  REASONS,
  BODY_BOUND_METHODS,
  argsDigest,
  callResource,
  httpResource,
  refusalPayload,
} from './engine';
export type { AuthorityFacts, AuthoritySource, Call, Decision, GuardLogSink, GuardOptions } from './engine';
export { GRANT_EPOCH_KEY } from './epochs';
export type { EpochSource } from './epochs';
export { Refused, guardHandler as require, guardHandler, requireAll } from './function';
export type { RequireOptions } from './function';
export { checkRequest, refusalResponse, statusFor } from './http';
export type { CheckRequestOptions, PeerCertificateOptions } from './http';
export const CREDENTIAL_ARG = 'credential';
export const CREDENTIAL_META_KEY = 'com.vouch-protocol/credential';
export const SESSION_VOUCHER_META_KEY = 'com.vouch-protocol/session-voucher';
