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
export { REASON_AUDIT_NOT_WRITTEN } from './audit';
export type { AuditOptions, AuditSetting } from './audit';
export type { RevocationCheck } from './engine';
export { checkAgentCard, CARD_ACTION, CARD_RESOURCE, DETAIL_CARD_ADDRESS, DETAIL_CARD_CHANGED, DETAIL_CARD_FOREIGN } from './a2a';
export { A2A_EXTENSION_URI } from './cards';
export type { CheckAgentCardOptions } from './a2a';
export { checkToolCall } from './openai';
export type { CheckToolCallOptions } from './openai';
export { HasuraWebhook, HASURA_ACTION } from './hasura';
export type { HasuraHeaders, HasuraWebhookOptions, RoleMapping } from './hasura';
export { revoke, unrevoke, revoked } from './revoking';
export type { RevokeResult, RevokedEntry, RevokeWhat } from './revoking';
export { GRANT_EPOCH_KEY } from './epochs';
export type { EpochSource } from './epochs';
export { Refused, guardHandler, requireAll } from './function';
export type { RequireOptions } from './function';
export { callSpend, checkAmount } from './amount';
export type { Amount } from './amount';
export { checkResource, resourceProblem } from '../template';
export type { Resource } from '../template';
export { checkRequest, refusalResponse, statusFor, SESSION_PROOF_HEADER } from './http';
export type { CheckRequestOptions, PeerCertificateOptions } from './http';
export const CREDENTIAL_ARG = 'credential';
export const CREDENTIAL_META_KEY = 'com.vouch-protocol/credential';
export const LIVE_PASS_META_KEY = 'com.vouch-protocol/live-pass';
/** In an MCP request's `_meta`: the session proof of a call under a card counted at a vitals service. */
export const SESSION_PROOF_META_KEY = 'com.vouch-protocol/session-proof';
/** In a tool's `_meta`, in an MCP tool listing: what to sign, `{ resource: 'reports/{path}' }`. */
export const INTENT_META_KEY = 'com.vouch-protocol/intent';
