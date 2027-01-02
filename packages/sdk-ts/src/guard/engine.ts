/**
 * The guard engine: one decision function for every adapter.
 *
 * `new Guard(policy).check(credential, call)` answers whether one call may
 * run. Faithful port of vouch/guard/_engine.py: the same steps, in the same
 * order, with the same fixed refusal strings.
 *
 *  1. Read the credential (size cap, nesting limit, must be a JSON object).
 *  2. Check the claimed issuer against `policy.trust`, before anything is
 *     fetched.
 *  3. Check the claimed intent is exactly this call, and not a grant.
 *  4. Check the lifetime cap and the delegation chain rules.
 *  5. Ask the rules on the claimed values. When they refuse, verify without
 *     using the credential up: a genuine credential gets the rules' reason,
 *     one that does not verify gets its verification failure.
 *  6. Verify (proofs, issuer binding, window, chain from the roots, status).
 *  7. Check the verified values again, and ask the rules again.
 *  8. The tier's freshness checks (livePass, authority state,
 *     equivocation proofs), grant epochs, the DID revocation registry, the
 *     caller's workspace, then the amount when it is given as a function.
 *
 * The rules behind steps 6 and 8 run in the Rust core (`../core`), the same
 * code as every other Vouch Protocol SDK: this engine fetches, keeps the
 * replay store and asks the host's authority source.
 *  9. Read the clock again, since looking things up takes time: a credential,
 *     grant, status list, live pass, authority state, intent seal or
 *     workspace binding that ended meanwhile is refused.
 *     Mark the credential used, last, then read the clock once more, since
 *     the store takes time too.
 * 10. Allow.
 */

import { createHash } from 'node:crypto';

import { core, coreJson, coreMessage, ruleCall } from '../core';
import { vouchDebug } from '../debug';
import { proofSuites } from '../data-integrity-hybrid';
import { REASON_REPLICA_CHAIN_TOO_LONG } from '../grant-chain';
import { rawEd25519 } from '../intent-freshness';
import { codeFor, helpFor, verifierHelpCase, type RefusalCode } from '../help';
import { canonicalizeExact, canonicalizeToString } from '../jcs';
import { type EquivocationKey } from '../lineage';
import { decode as decodeMultikey, encodeEd25519Public, MLDSA_ALGORITHMS } from '../multikey';
import {
  authorityRule,
  chainRequired,
  chainRoots,
  delegatesAccepted,
  grantTooLong,
  MAX_GRANT_LIFETIME_LIMIT,
  MIN_GRANT_LIFETIME,
  PolicyError,
  resolvePolicy,
  tierOf,
  type Policy,
} from '../policy';
import { RevocationUnavailable } from '../revocation-registry';
import { callersByName, namesDocument } from '../policy/names';
import { RevokedList, listNames } from '../policy/revoked';
import { pathAsWritten } from '../paths';
import {
  revocation,
  revokedEntries,
  type RevokedEntry,
  type RevokedPlace,
  type RevokeResult,
  type RevokeWhat,
} from './revoking';
import {
  REASON_INVALID_RESOURCE,
  REASON_MALFORMED_RULES,
  REASON_NO_MATCHING_RULE,
  REASON_RESOURCE_OUTSIDE_SCOPE,
  REASON_UNKNOWN_DID,
  STRICT_FORM,
  TIERS,
  urlText,
} from '../policy/rules';
import type { RuleDecision, RuleSet } from '../policy/rules';
import { type ReplayStore } from '../replay';
import { DETAIL_SIGNED_CALL, jobAnswer, jobCallResource, jobOf, jobRule, jobTime, JOB_RESOURCE_PREFIX, type JobCheck, type JobDecision, type JobStore, type JobTaken } from '../job';
import { FileJobStore } from '../job-file';
import { countsSignedCalls } from '../job-vitals';
import { TryReporter, type TakesReports } from './reports';
import type { AgentIdentity } from '../agent';
import type { Signer } from '../signer';
import {
  REASON_AUDIT_NOT_WRITTEN,
  ready as auditReady,
  record,
  startRecording,
  type AuditSetting,
  type Recording,
} from './audit';
import { epochsLeftOut, type EpochSource, grantEpochRefusal, NOTE_AHEAD, sourceEpochs } from './epochs';
import { MAX_LIST_VALUES, safeFetchBytes, safeFetchJson, type JsonFetcher } from '../safe-fetch';
import { DID_WEBVH_ACCEPT, type DidLogFetcher } from '../did-webvh';
import {
  DETAIL_BINDING_INVALID,
  DETAIL_MISMATCH as DETAIL_SPIFFE_MISMATCH,
  DETAIL_NO_BINDING,
  DETAIL_NO_PEER,
  DETAIL_PEER_MALFORMED,
  DETAIL_TRUST_DOMAIN,
  type SpiffeBindings,
} from '../spiffe';
import { TemplateError, fillTemplate, WHOLE_NUMBER_KIND, type Resource } from '../template';
import {
  ATTR_ACTION,
  ATTR_CREDENTIAL_ID,
  ATTR_DID,
  ATTR_REFUSED_ISSUER,
  ATTR_RULE_ID,
  ATTR_TIER,
  ATTR_TRANSPORT,
  guardAction,
  logDigest,
  observe,
  refusedIssuer,
  showableText,
  telemetryEnabled,
} from '../telemetry';
import { dateToNs, tryParseProtocolTimeNs } from '../timefmt';
import {
  defaultReplayStore,
  hasEnded,
  keepUntilMs,
  replayIdentity,
  statusRefusal,
  issuerMldsaKeyOf,
  onEd25519Of,
  type OnEd25519,
  verifyWithoutSpan,
} from '../verifier';

// -- the refusal vocabulary (shared with the Python engine) -------------------

/** The most a did:webvh log may be, as the default log fetch allows (1 MiB). */
const DID_WEBVH_MAX_LOG_BYTES = 1024 * 1024;

export const REASON_NO_CREDENTIAL = 'no credential';
export const REASON_NOT_READABLE = 'credential not readable';
export const REASON_BODY_TOO_LARGE = 'request body too large';
export const REASON_UNTRUSTED_ISSUER = 'untrusted issuer';
export const REASON_DID_NOT_VERIFY = 'credential did not verify';
export const REASON_MISMATCH = 'credential does not match request';
export const REASON_ALREADY_USED = 'credential already used';
export const REASON_REVOKED = 'credential revoked';
export const REASON_SUSPENDED = 'credential suspended';
export const REASON_STATUS_UNAVAILABLE = 'revocation status unavailable';
export const REASON_GRANT_REVOKED = 'grant revoked';
export const REASON_GRANT_SUSPENDED = 'grant suspended';
export const REASON_GRANT_STATUS_UNAVAILABLE = 'grant status unavailable';
export const REASON_NOT_PROTECTED = 'tool is not protected';
export const REASON_BUSY = 'too many credential checks in progress';
export const REASON_BUSY_ISSUER = 'too many credential checks in progress for this issuer';
export const REASON_NO_SESSION = 'no live session';
export const REASON_LOW_TRUST = 'trust below threshold';
export const REASON_AUTHORITY = 'authority not fresh';
export const REASON_INTENT = 'intent not fresh';
export { REASON_AUDIT_NOT_WRITTEN };

// The refusals over a status list that was not used, and what the log says
// when one was fetched and nothing was wrong with the list itself.
const LIST_NOT_USED = [REASON_STATUS_UNAVAILABLE, REASON_GRANT_STATUS_UNAVAILABLE];
const LIST_NOT_FETCHED = 'the status list could not be fetched';
/** In `unusable`: a list the verifier had no time left to ask for. */
const NOT_ASKED_FOR = '\u0000not asked for';
const NOTHING_FETCHES = 'nothing fetches status lists here: give the guard a statusFetch function';
const LIST_DOES_NOT_FIT =
  'the status list does not fit this credential: it has expired, its signature is wrong, or it is another list';

/** The consequence tier number a freshness tier's seal check reports (Section 11.9: high is 3, critical is 4). */
const SEAL_TIER: Record<string, number> = { routine: 0, sensitive: 3, critical: 4 };
/** "No pulse boundary known": every seal is after it, so only the receipt and intentSealMaxAge decide. */
const NO_PULSE = '1970-01-01T00:00:00Z';

export const DETAIL_NOT_JSON = 'not valid JSON';
export const DETAIL_TOO_DEEP = 'nested too deeply';
export const DETAIL_NOT_OBJECT = 'credential must be a JSON object';
export const DETAIL_TOO_LARGE = 'credential too large';
export const DETAIL_NO_ISSUER = 'no issuer';
export const DETAIL_FAILED = 'signature, issuer binding, or validity window failed';
/** For the log only. */
const NOTE_ENDED = 'the credential ended while it was being checked';
/** The log note when a status list stops counting while the call is checked. */
const NOTE_LIST_ENDED = 'a status list stopped counting while the call was being checked';
/** What the verifier says when a credential, a proof or a grant has ended. */
const END_REASONS = new Set(['the credential expired', 'a proof expired', 'delegation_expired']);
// The verifier's causes for a refusal over the validity window: whether the
// signature holds. A credential that ended during the check keeps its own note.
const WINDOW_CAUSES = new Set(['the signature holds', 'the signature does not hold']);
export const DETAIL_CHAIN_REQUIRED = 'delegation chain required';
export const DETAIL_CHAIN_UNTRUSTED = 'delegation chain is not trusted';
export const DETAIL_SCOPE = 'scope exceeds the delegating grant';
export const DETAIL_GRANT_EXPIRED = 'a delegating grant has expired';
export const DETAIL_GRANT_NOT_YET_VALID = 'a delegating grant is not valid yet';
export const DETAIL_GRANT_WINDOW = "validity window reaches outside the delegating grant's";
export const DETAIL_LIFETIME = 'validity window is longer than this server accepts';
/** Details under "no live session", from the core (live_pass_detail). */
export const DETAIL_PASS_MISSING = 'no live pass came with the call';
export const DETAIL_PASS_EXPIRED = 'the live pass has expired';
export const DETAIL_PASS_NOT_YET = 'the live pass is not valid yet';
export const DETAIL_PASS_OTHER = 'the live pass is not for this identity';
export const DETAIL_PASS_FAILED = 'the live pass did not verify';
export const DETAIL_GRANT_LIFETIME = 'a grant in the chain lasts longer than this server accepts';
export const DETAIL_STORE_UNAVAILABLE = 'replay store unavailable';
export const DETAIL_GRANT = 'a delegation grant is not a call credential';
export const DETAIL_NOT_CANONICAL = 'arguments cannot be canonicalized';
export const DETAIL_NO_TARGET = 'the policy has no target, the name callers sign for';
export const DETAIL_TEMPLATE = 'an argument does not fit the resource template';
/** A `resource` function gave text with `*`: no template is involved. Same words as Python. */
export const DETAIL_STAR_FROM_FUNCTION =
  "the resource holds '*', which a rule reads as a pattern for many names: a resource function gives one name";
export const DETAIL_RESOURCE = 'intent.resource does not match these arguments';
/** A copy of an agent (a replica) handed on what it may not (the core's DETAIL_REPLICA). */
export const DETAIL_REPLICA = 'a copy of an agent cannot hand this on: ask the agent it was copied from';
/** The fixed words the core may give under "no live session"; nothing else is taken as a detail. */
const PASS_DETAILS: ReadonlySet<string> = new Set([
  DETAIL_PASS_MISSING,
  DETAIL_PASS_EXPIRED,
  DETAIL_PASS_NOT_YET,
  DETAIL_PASS_OTHER,
  DETAIL_PASS_FAILED,
]);
export const DETAIL_AMOUNT = 'intent.amount does not match the amount this call spends';
export const DETAIL_CALL_AMOUNT = "the call's amount is not a finite number the guard can compare";
// Detail under "authority not fresh".
export const DETAIL_GRANT_EPOCH = "a delegating grant is not under its delegate's current authority epoch";
// Details for a refusal by this server's own revoked list.
export const DETAIL_REVOKED_AGENT = 'this server revoked the agent, or one above it';
export const DETAIL_REVOKED_GRANT = 'this server revoked it';
export const DETAIL_REVOKED_LIST = "this server's revoked list cannot be used";
/** The server reads which workspace a call comes from, and its guard was built without `spiffe`. */
export const DETAIL_NO_WORKSPACE_CHECK = 'this server does not check which workspace a call comes from';

/** A detail for a trace: a fixed one, or the fixed start of the one for a template. */
function fixedDetail(detail: string | undefined): string | undefined {
  const start = detail?.startsWith(`${DETAIL_TEMPLATE}: `) ? DETAIL_TEMPLATE : detail;
  return start !== undefined && (FIXED_DETAILS.has(start) || SPIFFE_DETAILS.has(start) || ADDED_WORDS.has(start))
    ? start
    : undefined;
}

/** Fixed refusal words an adapter adds to its own refusals (the A2A card check). */
const ADDED_WORDS = new Set<string>();

/**
 * Let a refused log line and span show these words as written. An adapter calls
 * this once, with its own constant sentences, never text built from a call.
 *
 * @internal
 */
export function addFixedWords(...words: string[]): void {
  for (const word of words) ADDED_WORDS.add(word);
}

const FIXED_DETAILS = new Set([
  DETAIL_NOT_JSON,
  DETAIL_TOO_DEEP,
  DETAIL_NOT_OBJECT,
  DETAIL_TOO_LARGE,
  DETAIL_NO_ISSUER,
  DETAIL_FAILED,
  DETAIL_CHAIN_REQUIRED,
  DETAIL_CHAIN_UNTRUSTED,
  DETAIL_SCOPE,
  DETAIL_GRANT_EXPIRED,
  DETAIL_GRANT_NOT_YET_VALID,
  DETAIL_GRANT_WINDOW,
  DETAIL_LIFETIME,
  DETAIL_GRANT_LIFETIME,
  DETAIL_PASS_MISSING,
  DETAIL_PASS_EXPIRED,
  DETAIL_PASS_NOT_YET,
  DETAIL_PASS_OTHER,
  DETAIL_PASS_FAILED,
  DETAIL_STORE_UNAVAILABLE,
  DETAIL_GRANT,
  DETAIL_NOT_CANONICAL,
  DETAIL_NO_TARGET,
  DETAIL_TEMPLATE,
  DETAIL_STAR_FROM_FUNCTION,
  DETAIL_RESOURCE,
  DETAIL_AMOUNT,
  DETAIL_CALL_AMOUNT,
  DETAIL_GRANT_EPOCH,
  DETAIL_NO_WORKSPACE_CHECK,
  DETAIL_REVOKED_AGENT,
  DETAIL_REVOKED_GRANT,
  DETAIL_REVOKED_LIST,
  DETAIL_REPLICA,
  ...PASS_DETAILS,
  DETAIL_SIGNED_CALL,
]);

/** The reasons the rules give. A refused line's note may name one of these. */
const RULE_REASONS: readonly string[] = [
  REASON_UNKNOWN_DID,
  REASON_NO_MATCHING_RULE,
  REASON_RESOURCE_OUTSIDE_SCOPE,
  REASON_INVALID_RESOURCE,
  REASON_MALFORMED_RULES,
];

/** Every reason a guard can give (the rules' reasons included). */
export const REASONS: readonly string[] = [
  REASON_NO_CREDENTIAL,
  REASON_NOT_READABLE,
  REASON_BODY_TOO_LARGE,
  REASON_UNTRUSTED_ISSUER,
  REASON_DID_NOT_VERIFY,
  REASON_MISMATCH,
  REASON_ALREADY_USED,
  REASON_REVOKED,
  REASON_SUSPENDED,
  REASON_STATUS_UNAVAILABLE,
  REASON_GRANT_REVOKED,
  REASON_GRANT_SUSPENDED,
  REASON_GRANT_STATUS_UNAVAILABLE,
  REASON_NOT_PROTECTED,
  REASON_BUSY,
  REASON_BUSY_ISSUER,
  REASON_NO_SESSION,
  REASON_LOW_TRUST,
  REASON_AUTHORITY,
  REASON_INTENT,
  REASON_AUDIT_NOT_WRITTEN,
  ...RULE_REASONS,
];

const STORE_FAILURES = new Set([
  'the replay store could not answer',
  'the replay store has no synchronous check-and-mark',
]);
const STATUS_REFUSALS: Record<string, string> = {
  revoked: REASON_REVOKED,
  suspended: REASON_SUSPENDED,
  status_unavailable: REASON_STATUS_UNAVAILABLE,
  delegation_revoked: REASON_GRANT_REVOKED,
  delegation_suspended: REASON_GRANT_SUSPENDED,
  delegation_status_unavailable: REASON_GRANT_STATUS_UNAVAILABLE,
  // This server's own revoked list (vouch revoke).
  'revoked_here:agent': REASON_REVOKED,
  'revoked_here:grant': REASON_GRANT_REVOKED,
  revoked_list_unavailable: REASON_STATUS_UNAVAILABLE,
  'this credential was already used': REASON_ALREADY_USED,
};
const REVOKED_HERE: Record<string, string> = {
  'revoked_here:agent': DETAIL_REVOKED_AGENT,
  'revoked_here:grant': DETAIL_REVOKED_GRANT,
  revoked_list_unavailable: DETAIL_REVOKED_LIST,
};

const MAX_NESTING = 64;

/**
 * On a {@link Call}: the job counters that counted this very call a moment
 * ago, for a guard around the same tool. A counter among them does not count
 * it again, and one that counts it now is added. Two counters with the same
 * store id are two: each counts the call. Not in the package's exports, so
 * nothing that comes with a request can say it.
 *
 * @internal
 */
export const COUNTED: unique symbol = Symbol('counted');

/** One call, as the guard sees it. */
export interface Call {
  /** The tool name, the route's action, `operate` for a card. */
  action: string;
  /** The string the credential's intent.resource must equal. */
  resource: string;
  /**
   * A second text for the same call that counts too: its arguments as the
   * caller sent them, before defaults were filled in.
   */
  resourceAsSent?: string;
  /** The target the credential must name; undefined means the policy's. */
  target?: string;
  transport?: string;
  /** Mark the credential used when allowed (false only for published documents). */
  consume?: boolean;
  /**
   * The call's arguments (the `credential` key left out), set by an adapter
   * that has them. A call under a job card signs their hash, and the card's
   * lines read them.
   */
  arguments?: Record<string, unknown>;
  /**
   * The same arguments as the caller sent them, before the tool's defaults
   * were filled in, set by an adapter that fills defaults. A call under a job
   * card may sign either set; the card's lines then read the set it signed.
   */
  argumentsAsSent?: Record<string, unknown>;
  /**
   * The names of the arguments the tool takes, when the adapter knows them. A
   * call under a job card that has any other argument is refused: the tool
   * would run without it, and the card may count by it. Left out, nothing is
   * checked.
   */
  takes?: readonly string[];
  /**
   * The tool takes arguments that are not in `takes` too, such as one whose
   * schema has `additionalProperties`. Nobody can say what it does with one of
   * those. So when the job card goes by an argument, a call that sends one is
   * refused. For a tool that names no argument at all (`takes` is empty), a
   * call may send the arguments the card's lines name.
   */
  takesAny?: boolean;
  /** Set by our own tool wrappers alone (see {@link COUNTED}). */
  [COUNTED]?: Set<unknown>;
  tier?: string;
  livePass?: unknown;
  /**
   * The session proof that came beside the call: the call credential signed
   * again by the session key its job pass names. A call under a card counted
   * at a vitals service needs it.
   */
  sessionProof?: unknown;
  /**
   * The caller's SPIFFE ID, read from its verified mTLS certificate
   * (`peerSpiffeIdFromSocket`). A guard built without `spiffe` does not check it, so it refuses the call.
   */
  peerSpiffeId?: string;
  /** True when your server read the caller's certificate, whether or not it held a SPIFFE ID. */
  peerRead?: boolean;
  /** A `VouchSpiffeBinding` that came with the call. Used only by bindings that accept presented ones. */
  spiffeBinding?: unknown;
  /**
   * The DIDs your own code gives something to, outside the policy (a role for
   * one DID, say). The guard checks a call by one of them as it does one by a
   * DID its policy names. New in 6.1.0.
   */
  callersByName?: readonly string[];
  /**
   * What the decision log line shows for what the call acts on. A refused
   * line shows its digest. With `logArgs` set, undefined means the line shows
   * the arguments' digest alone.
   */
  logResource?: string;
  /**
   * The digest of the call's arguments (`args=sha256:...`, or `args=-`), set
   * by an adapter that has one. Both lines show it after the resource, as it is.
   */
  logArgs?: string;
  /** Set by an adapter that could not compute the resource (the error's name, for the log). */
  resourceError?: string;
  /**
   * What this call really spends, read by the tool from its own arguments.
   * When set, the credential's intent.amount must equal it, so an agent
   * cannot state a small amount and spend a large one. A finite number of at
   * most 2^53 - 1 in size either way; anything else refuses the call.
   * Undefined (or null) compares nothing; a spend cap in the grant still
   * needs the amount stated. Or a function that gives the number, which the
   * guard calls only for a credential that passed every other check.
   */
  amount?: number | (() => number | Promise<number>);
}

/** The guard's answer. `reason` and `detail` are fixed strings. */
export interface Decision {
  allowed: boolean;
  reason?: string;
  detail?: string;
  passport?: Record<string, unknown>;
  ruleId?: string;
  issuer?: string;
  /** For the operator's log line only. */
  note?: string;
  /**
   * For an allowed call under a job card: the agents below the card that were
   * checked on their Ed25519 signature alone. The record carries no other, or
   * this guard has no ML-DSA key for them (`note` then says so, and so does the
   * log). Pin an agent's ML-DSA key in `trust.keys` to require both from it.
   */
  oneSignature?: string[];
  /** What to do next, in one or two plain sentences: fixed text, set on a refusal that the table has help for. */
  help?: string;
  /**
   * The exact fixed code, when a chain of grants was refused or the credential was already used (see `REFUSAL_CODES`).
   * It can say more than `reason` and `detail` do, so it is for your own code and your log. To a caller send
   * `codeFor(decision.reason, decision.detail)`, as `refusalPayload` does. Never let it decide whether a call may run.
   * It is a hidden key: JSON.stringify and a spread of the decision leave it out.
   */
  code?: RefusalCode;
  /**
   * The case of the help, when the guard or its adapter knows more than the
   * reason and detail say, such as which check failed or that the tool is in
   * the list the caller sees. It only picks the help, from the same table:
   * `refusalPayload` sends `helpFor(reason, detail, helpCase)`. The guard sets
   * it as a hidden key, as `code` is.
   */
  helpCase?: string;
  /**
   * A time the help of `helpCase` names, such as when the request stopped being
   * valid: only a time from a signature that holds. A hidden key, as `code` is.
   */
  helpTime?: string;
  /**
   * On the answer for a web request: whether the guard looked for a credential in the request's body. When it is
   * false, nobody checked a `vouchProtocol` member there, so do not use one. A hidden key, as `code` is. New in 6.1.0.
   */
  lookedInBody?: boolean;
}

/**
 * What the host knows about the caller's authority right now.
 *
 * - `lastSeenEpoch`: the highest authority epoch this verifier has learned.
 * - `currentStatus`: the authority's current status, when known.
 * - `liveCosignOk`: whether a live co-sign came with the call and verified.
 * - `state`: the AuthorityState attached to the call (object or JSON text).
 * - `trustedAuthorities`: `{authority DID: {ed25519: base64 key, or null for
 *   a did:key, mldsa: "u" Multikey}}`; with it, `state` must verify under a
 *   trusted authority and match the live pass's `authorityStateDigest`.
 * - `requirePostQuantum`: `false` takes an attached state with one signature,
 *   from an authority on 5.0.0 or older.
 * - `livePassEpoch`: the epoch the live pass was minted under, when the host
 *   knows it from elsewhere (otherwise it is read from a live pass that records
 *   a verified state; a lone `authorityEpoch` never counts).
 * - `equivocations`: equivocation proofs the host holds. A proof that holds
 *   for the caller, or for any DID in its delegation chain, refuses the call
 *   on every tier.
 * - `equivocationKeys`: `{DID: key}` for chain members whose key is not in
 *   their DID.
 */
export interface AuthorityFacts {
  lastSeenEpoch?: number | null;
  currentStatus?: string | null;
  liveCosignOk?: boolean | null;
  state?: unknown;
  trustedAuthorities?: unknown;
  requirePostQuantum?: boolean;
  livePassEpoch?: number | null;
  equivocations?: unknown[];
  equivocationKeys?: Record<string, EquivocationKey>;
}

export type AuthoritySource = (issuer: string, livePass: unknown) => AuthorityFacts | Promise<AuthorityFacts>;

export interface GuardOptions {
  /** Wins over the policy's network.replayStore (which this package cannot open). */
  replayStore?: ReplayStore;
  /**
   * Where calls under a job card are counted, such as a `MemoryJobStore`. Its
   * `storeId` must be the one the card names. Without one, a guard in Node
   * counts in the folder store the card names on this computer
   * (`FileJobStore`, made by `vouch job`), shared by every guard here; where
   * there is none, every call under a card is refused. When the guards of
   * one job run on several servers, a `VitalsJobStore`: each call is counted
   * at the vitals service, and looked at there once more right before the
   * tool runs.
   */
  jobStore?: JobStore;
  /**
   * This guard's own identity (a did:key `Agent` or `Signer`). A job card
   * whose `watchedBy` names it gets a report of each call this guard refuses
   * as outside the card, sent to the card's vitals service in the background
   * (`jobStore` must be a `VitalsJobStore`). The vitals service checks each
   * reported call again, and pauses an agent after three real tries. A report
   * never holds up or changes an answer.
   */
  identity?: AgentIdentity | Signer;
  statusFetch?: JsonFetcher;
  didFetch?: JsonFetcher;
  authoritySource?: AuthoritySource;
  /**
   * With it, a call is allowed only when `peerSpiffeId` (the caller's mTLS
   * SPIFFE ID) is the one a valid binding, signed by the verified issuer,
   * names. Off when not given. An object of your own needs `refusal(did,
   * peerSpiffeId, options)`. Give it `spiffeIds(did)` too, which returns the
   * SPIFFE IDs you keep for that agent, or an empty list. An agent with an ID
   * there needs a key you have for it yourself, or one that the root's own
   * grant names. Without `spiffeIds` that holds for every agent, except
   * under a job card.
   */
  spiffe?: SpiffeBindings;
  /**
   * The escrow's Ed25519 key (a Multikey, a JWK, or the 32 raw bytes). A tier
   * whose policy sets intentSealMaxAge accepts a call only when its credential
   * carries an escrow receipt (credentialSubject.justification.escrowReceipt)
   * that verifies under this key and whose depositedAt is recent enough
   * (Section 11.9); without the key every call on such a tier is refused.
   */
  escrowKey?: string | Record<string, unknown> | Uint8Array;
  /** The caller's last heartbeat pulse, a protocol time; with it, a seal made before that pulse is stale. */
  lastPulse?: (issuer: string) => string | undefined;
  /**
   * The authority epochs this guard knows (`epoch(did)`, such as
   * `AuthorityEpochs`). A delegated call is then accepted only when its
   * grants hold their delegates' current epochs (`intent.delegateeEpoch`;
   * ./epochs), on every tier. The check is always on, with no way to turn it
   * off, when the `authoritySource` serves epochs: it has an `epoch` method
   * (as `AuthorityEpochs.authoritySource` does), or the policy writes a tier
   * that checks the epoch (then the `lastSeenEpoch` it gives for a DID asked
   * with no live pass is used). Otherwise it runs only when `epochs` is given,
   * so a guard that verifies offline with nothing live needs nothing.
   */
  epochs?: EpochSource;
  /**
   * A DID revocation registry (`isRevoked(did)`, such as `RevocationRegistry`),
   * asked for the verified issuer and every DID in its chain before the
   * credential is marked used. "Revoked" refuses as `credential revoked`; no
   * answer within `network.fetchBudget`, or anything but true or false, as
   * `revocation status unavailable`.
   */
  revocationRegistry?: RevocationCheck;
  now?: () => Date;
  /**
   * Where the one line per decision goes. Left out or `true`: stderr, as
   * before. `false`: nowhere. A function: it gets the line and the decision,
   * for a host's own logger.
   */
  log?: boolean | GuardLogSink;
  /**
   * Where the guard records each decision (new in SDK 6.0.0). By default it
   * writes one entry for each decision, allowed or refused, to
   * `vouch-audit.jsonl` next to the policy file (or in the current folder for
   * rules written in code), before the answer goes back, as the policy's
   * `audit` says. This wins over the policy: `false` records nothing, a path
   * records in that file, and `{ file?, required? }` with `required: true`
   * also refuses a call whose entry could not be written (`audit not
   * written`). Entries never hold call arguments or secrets. Read the trail
   * with `vouch history <DID>`.
   */
  audit?: AuditSetting;
}

/** What a guard asks about each DID (see `GuardOptions.revocationRegistry`). */
export interface RevocationCheck {
  isRevoked(did: string): boolean | Promise<boolean>;
}

/**
 * What an adapter with more to check gives {@link Guard.checked}.
 *
 * @internal
 */
export interface CheckExtras {
  /** Mark a `consume: false` call's credential used once `then` passed, and hold it to the single-use lifetime cap. */
  singleUse?: boolean;
  /** Runs on the would-be allow, before the credential is marked used: a decision it returns is the answer. */
  then?: (decision: Decision) => Decision | undefined | Promise<Decision | undefined>;
  /**
   * Runs last, on a call every other check let through, after the mark and the
   * late checks: it takes what the call uses up, such as one of a task grant's
   * calls, so a call refused earlier takes nothing. A decision it returns is
   * the answer.
   */
  take?: () => Decision | undefined | Promise<Decision | undefined>;
}

/** Receives the guard's one line per decision (see `GuardOptions.log`). */
export type GuardLogSink = (line: string, decision: Decision) => void;

/** The structured refusal a transport sends back. */
export function refusalPayload(decision: Decision, name: string): Record<string, unknown> {
  const out: Record<string, unknown> = { error: 'refused', reason: decision.reason, tool: name };
  if (decision.detail) out.detail = decision.detail;
  // The code of exactly what is sent here, so it says no more than the reason and
  // the detail do. `decision.code` can say more, and stays on this side.
  const code = codeFor(decision.reason, decision.detail);
  if (code !== undefined) out.code = code;
  // Last, so every existing key keeps its place. Fixed text, never built from the call.
  const help = helpFor(decision.reason, decision.detail, decision.helpCase, decision.helpTime);
  if (help !== undefined) out.help = help;
  return out;
}

/** Why a call is refused when a `resource` function gives text with `*`. Same words as Python. */
export const STAR_FROM_FUNCTION = DETAIL_STAR_FROM_FUNCTION;

/**
 * The resource string a call with `args` binds to: by default the JCS of the
 * arguments (the `credential` key left out). A whole number outside the 64-bit
 * range is refused: JSON keeps only the nearest double of it, so write such an
 * amount as text. `resource` says what the call acts
 * on instead, as a path a grant can cover and a rule can match: a template such
 * as `reports/{path}`, filled from the arguments, or a function of them. Either
 * way the result names one thing, so it never holds `*`.
 *
 * @throws WholeNumberError an argument holds a whole number outside 64 bits,
 *   which two calls could share; TemplateError the arguments do not fit the
 *   template.
 *
 * @example
 * ```ts
 * import { callResource } from '@vouch-protocol-official/sdk';
 *
 * console.log(callResource({ to: 'bob', amount: 10 })); // {"amount":10,"to":"bob"}
 * ```
 */
export function callResource(
  args: Record<string, unknown>,
  resource?: Resource,
): string {
  const payload: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(args)) {
    if (key !== 'credential') payload[key] = value;
  }
  if (resource !== undefined) {
    const value = typeof resource === 'string' ? fillTemplate(resource, payload) : resource(payload);
    if (typeof resource === 'string' && value === '') throw new TemplateError('the template gives no text for these arguments');
    if (typeof value !== 'string' || value.length === 0) {
      throw new Error('resource must give a non-empty string');
    }
    if (typeof resource !== 'string' && value.includes('*')) {
      // A function's result is one name too, as a filled template is.
      throw new TemplateError(STAR_FROM_FUNCTION);
    }
    return value;
  }
  return canonicalizeExact(payload);
}

/**
 * HTTP methods whose body is part of the resource by default. POST, PUT and
 * PATCH are always bound (an empty body binds the digest of zero bytes);
 * DELETE is bound when it carries a body.
 */
export const BODY_BOUND_METHODS = ['POST', 'PUT', 'PATCH', 'DELETE'];

const BODY_BOUND_WHEN_PRESENT = ['DELETE'];

/**
 * The member of a JSON request body that carries the credential, the live pass
 * and the session proof in place of the headers:
 * `{"vouchProtocol": {"credential": {...}}, ...}`.
 */
export const BODY_MEMBER = 'vouchProtocol';

export { urlText };

/** The start of a web address and its path, query and fragment. */
const URL_PIECES = /^([A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*)([^?#]*)(?:\?([^#]*))?/;

/**
 * The default resource of an HTTP request: the upper-case method, a space and
 * the URL (`METHOD <url>`), and for POST, PUT and PATCH, and DELETE with a
 * body, `METHOD <url>#sha256:<hex of the body>`. The path and query are
 * written in the one form the guards sign (see urlText), an empty path is
 * `/`, and a fragment, which a client never sends, is left out. Same as
 * Python's `vouch.guard.http_resource`.
 *
 * To send the credential in the body instead of a header, give `body` as a
 * plain object, and send that object with the credential in it. The hash is then
 * that of the object in its one canonical form (RFC 8785), without
 * `vouchProtocol`.
 *
 * ```ts
 * const url = 'https://api.example/charge';
 * const body = { amount: 5 };
 * const credential = await agent.sign({
 *   action: 'charge', target: 'shop', resource: httpResource('POST', url, body),
 * });
 * await fetch(url, {
 *   method: 'POST',
 *   headers: { 'content-type': 'application/json' },
 *   body: JSON.stringify({ ...body, vouchProtocol: { credential } }),
 * });
 * ```
 *
 * @throws Error the object holds something with no exact JSON form.
 */
export function httpResource(method: string, url: string, body?: Uint8Array | Record<string, unknown>): string {
  if (body !== undefined && !ArrayBuffer.isView(body)) {
    const { [BODY_MEMBER]: _proofs, ...rest } = body;
    body = new TextEncoder().encode(canonicalizeExact(rest));
  }
  const pieces = URL_PIECES.exec(url);
  if (pieces !== null) {
    url = pieces[1] + (urlText(pieces[2]) || '/') + (pieces[3] === undefined ? '' : `?${urlText(pieces[3], true)}`);
  }
  const verb = method.toUpperCase();
  if (BODY_BOUND_METHODS.includes(verb) && (!BODY_BOUND_WHEN_PRESENT.includes(verb) || (body !== undefined && body.length > 0))) {
    return `${verb} ${url}#sha256:${createHash('sha256').update(body ?? new Uint8Array()).digest('hex')}`;
  }
  return `${verb} ${url}`;
}

/** What a decision line shows for a call's arguments: a digest, never the values. */
export function argsDigest(args: Record<string, unknown>): string {
  const payload: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(args)) if (key !== 'credential') payload[key] = value;
  try {
    return `args=sha256:${createHash('sha256').update(canonicalizeToString(payload), 'utf8').digest('hex').slice(0, 16)}`;
  } catch {
    return 'args=-';
  }
}

// The exact code is kept as a hidden key, so `decision.code` reads it, while
// JSON.stringify or a spread of the decision leaves it out (as in Python). A
// decision sent whole to a caller then says no more than its reason and detail.
function withCode(out: Decision, code: RefusalCode | undefined, helpCase?: string, helpTime?: string): Decision {
  if (code !== undefined) {
    Object.defineProperty(out, 'code', { value: code, enumerable: false, writable: true, configurable: true });
  }
  if (typeof helpCase === 'string') {
    Object.defineProperty(out, 'helpCase', { value: helpCase, enumerable: false, writable: true, configurable: true });
    if (typeof helpTime === 'string') {
      Object.defineProperty(out, 'helpTime', { value: helpTime, enumerable: false, writable: true, configurable: true });
    }
  }
  return out;
}

/**
 * For the server's log: the entry whose `except` refused the call, and whether
 * it covers the call or the resource is not in a strict form, which that
 * `except` needs. The caller's refusal never names it.
 */
function fenceNote(rules: RuleDecision): Partial<Decision> {
  if (!rules.fence) return {};
  return { note: fenceWords(rules.fence, rules.notPlain === true) };
}

/** The log note for the entry `ruleId` whose `except` refused a call (see {@link fenceNote}). */
function fenceWords(ruleId: string, notPlain: boolean): string {
  if (notPlain) {
    return `the resource is not in a strict form, which the except in rule ${ruleId} needs: ${STRICT_FORM}`;
  }
  return `an except in rule ${ruleId}`;
}

/**
 * Every note {@link fenceNote} can give for `rules`: the policy's own words,
 * which a refused log line shows as written.
 */
function fenceNotes(rules: RuleSet): Set<string> {
  const out = new Set<string>();
  for (const entries of rules.fenceMap().values()) {
    for (const rule of entries) {
      if (rule.id) for (const notPlain of [false, true]) out.add(fenceWords(rule.id, notPlain));
    }
  }
  return out;
}

/** One answer of the core's `job.guard`. */
interface JobGuardStep {
  next: 'mark' | 'late' | 'take' | 'done';
  job: boolean;
  store?: 'take' | 'free';
  storeId?: string | null;
  check?: Record<string, unknown>;
  decision?: JobDecision;
}

/** True when a call may be under a job card: the core is asked then. */
function maybeJob(credential: Record<string, unknown>, call: Call): boolean {
  if (typeof call.resource === 'string' && call.resource.startsWith(JOB_RESOURCE_PREFIX)) return true;
  const links = asObj(credential.credentialSubject)?.delegationChain;
  if (!Array.isArray(links) || links.length === 0) return false;
  return jobOf(asObj(links[0])?.parentCredential) !== null;
}

/** `claimed` when it is a job call resource for exactly these arguments, else undefined. */
function jobResourceOf(claimed: unknown, args: Record<string, unknown>): string | undefined {
  if (typeof claimed !== 'string' || !claimed.startsWith(JOB_RESOURCE_PREFIX)) return undefined;
  const cardId = claimed.slice(JOB_RESOURCE_PREFIX.length).split('/', 1)[0];
  if (!cardId) return undefined;
  try {
    return jobCallResource(cardId, args) === claimed ? claimed : undefined;
  } catch {
    return undefined;
  }
}

/** Refusals for a job pass that is gone: after a stop the vitals service
 * gives no new pass, so a helper's call ends up here. */
const PASS_GONE = new Set(['job_pass_missing', 'job_pass_stale', 'job_session_proof_missing']);

/**
 * A job card may count by an argument the tool never reads, so the call says
 * one number there and the tool runs with another.
 */
const NOT_TAKEN: JobDecision = {
  allowed: false,
  code: 'job_outside',
  detail: 'the call has an argument this tool does not take',
};

const NOT_LISTED: JobDecision = {
  allowed: false,
  code: 'job_outside',
  detail: 'this tool takes any argument, and the call has one that the tool does not list',
};

/** The arguments the card's lines for `action` go by: the ones they rule on, count or add up. */
function argumentsNamed(card: unknown, action: unknown): Set<string> {
  const lines = (jobOf(card)?.lines ?? []) as { action: string; where?: object; different?: string; total?: { argument: string } }[];
  return new Set(
    lines
      .filter((line) => line.action === action)
      .flatMap((line) => [...Object.keys(line.where ?? {}), line.different, line.total?.argument])
      .filter((name): name is string => name !== undefined),
  );
}

/** The refusal of a call under a job card that sends an argument the tool may not read. */
function notTaken(credential: unknown, call: Call): JobDecision | undefined {
  if (call.takes === undefined && !call.takesAny) return undefined;
  const sent = Object.keys(call.arguments ?? {});
  if (sent.every((name) => call.takes?.includes(name))) return undefined;
  if (!call.takesAny) return NOT_TAKEN;
  const { delegationChain } = (credential as { credentialSubject: { delegationChain: { parentCredential: unknown }[] } }).credentialSubject;
  const named = argumentsNamed(delegationChain[0].parentCredential, call.action);
  const unlisted = named.size > 0 && (call.takes?.length || !sent.every((name) => named.has(name)));
  return unlisted ? NOT_LISTED : undefined;
}

/** The guard's refusal for the core's job answer, in its words. */
function jobRefusal(decided: JobDecision | undefined): Decision {
  const code = typeof decided?.code === 'string' ? decided.code : 'job_outside';
  const reason = typeof decided?.reason === 'string' ? decided.reason : jobReason(code);
  const detail = typeof decided?.detail === 'string' ? decided.detail : undefined;
  // The note is why the counter gave no answer: for the owner's log alone.
  return deny(reason, detail, { code: code as RefusalCode, ...(decided?.note !== undefined && { note: decided.note }) });
}

/** The core's words for a job refusal code. */
function jobReason(code: string): string {
  const reasons = jobRule<{ reasons: { code: string; reason: string }[] }>('job.reasons').reasons;
  return reasons.find((r) => r.code === code)?.reason ?? 'outside the job card';
}

function deny(reason: string, detail?: string, extra: Partial<Decision> = {}): Decision {
  const { code, helpCase, helpTime, ...rest } = extra;
  const out: Decision = { allowed: false, reason };
  if (detail !== undefined) out.detail = detail;
  return withCode({ ...out, ...rest }, code, helpCase, helpTime);
}

/**
 * Refused lines, said in full a few times, then counted.
 *
 * One caller that keeps sending the same refused call would fill the log
 * with lines that say the same thing. A refusal is the same when it has the
 * same caller, action, resource and words. The first five of one refusal in
 * a window print in full; the rest are counted, and one line says how many:
 * `DENY x75  <caller>  <action>  <resource>  <words>`, when 10 seconds have
 * passed since the window started, and when the program ends. Then a new
 * window starts, and the next five print in full again. A second caller's
 * refusals are its own, so they always print. The audit trail still has
 * every call. With `NODE_DEBUG=vouch`, every line is printed as it happens;
 * a `log` function of your own gets every line too.
 */
class RepeatedLines {
  /** Milliseconds a window lasts: the time between two count lines of one refusal. */
  static readonly WINDOW_MS = 10_000;
  /** The most refusals counted at once; past it, each is said and cleared. */
  static readonly MOST = 256;
  /** How many of one refusal print in full in a window before the rest are counted. */
  static readonly FULL = 5;
  private readonly groups = new Map<string, { key: string[]; count: number; at: number; said: number }>();

  constructor(
    private readonly write: (line: string) => void,
    private readonly now: () => number = Date.now,
  ) {
    sayAtExit(this);
  }

  /** Say `line` the first `FULL` times in a window that this caller is refused this action on this resource for these words, then count it. */
  say(issuer: string, action: string, resource: string, words: string, line: string): void {
    if (vouchDebug()) {
      this.write(line);
      return;
    }
    const now = this.now();
    const key = [issuer, action, resource, words];
    const id = key.join('\n');
    let group = this.groups.get(id);
    if (group === undefined) {
      if (this.groups.size >= RepeatedLines.MOST) this.flush(true);
      group = { key, count: 0, at: now, said: 0 };
      this.groups.set(id, group);
    }
    if (now - group.at >= RepeatedLines.WINDOW_MS) {
      // The window ended: its count is said, and a new one starts.
      if (group.count > 0) this.countLine(group);
      group.count = 0;
      group.said = 0;
      group.at = now;
    }
    if (group.said < RepeatedLines.FULL) {
      group.said += 1;
      this.write(line);
      return;
    }
    group.count += 1;
  }

  /** Say every count not said yet; `clear`: forget the refusals too. */
  flush(clear = false): void {
    const now = this.now();
    for (const group of this.groups.values()) {
      if (group.count > 0) {
        this.countLine(group);
        group.count = 0;
        group.said = 0;
        group.at = now;
      }
    }
    if (clear) this.groups.clear();
  }

  private countLine(group: { key: string[]; count: number }): void {
    this.write(`DENY x${group.count}  ${group.key.join('  ')}  (the same refusal again; the audit trail has each call)`);
  }
}

/** Every guard's repeated lines, said when the program ends; one exit listener for all. */
const atExit = new Set<WeakRef<RepeatedLines>>();
let exitHooked = false;

function sayAtExit(lines: RepeatedLines): void {
  if (!exitHooked && typeof process !== 'undefined' && typeof process.once === 'function') {
    exitHooked = true;
    process.once('exit', () => {
      for (const ref of atExit) {
        try {
          ref.deref()?.flush();
        } catch {
          // A count line at exit never matters more.
        }
      }
    });
  }
  if (atExit.size >= 1024) for (const ref of atExit) if (ref.deref() === undefined) atExit.delete(ref);
  atExit.add(new WeakRef(lines));
}

/** A refusal with its help and its code, from the table (a code from the verifier is the exact one, and is kept). */
function withHelp(decision: Decision): Decision {
  const { reason, detail } = decision;
  return withExtra(decision, {
    help: helpFor(reason, detail, decision.helpCase, decision.helpTime),
    code: codeFor(reason, detail),
  });
}

/** True for an object of names and values (not a list, not null). */
function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function withExtra(decision: Decision, extra: Partial<Decision>): Decision {
  const { code, helpCase, helpTime, ...rest } = extra;
  const out = { ...decision };
  for (const [key, value] of Object.entries(rest)) {
    if (value !== undefined && (out as Record<string, unknown>)[key] === undefined) {
      (out as Record<string, unknown>)[key] = value;
    }
  }
  const kept = decision.helpCase !== undefined;
  return withCode(out, decision.code ?? code, kept ? decision.helpCase : helpCase, kept ? decision.helpTime : helpTime);
}

/** The note of an allowed call under a job card that carries the Ed25519
 * proof alone, in the core's words (guard::NOTE_JOB_CALL_ED25519_ALONE). */
export const NOTE_JOB_CALL_ED25519_ALONE = 'the call under the job card is signed with Ed25519 alone';

/**
 * The start of the note when an ML-DSA proof below the card was not checked,
 * since this guard has no ML-DSA key for who signed it; their names follow
 * (guard::NOTE_ONLY_ED25519_CHECKED).
 */
export const NOTE_ONLY_ED25519_CHECKED = 'only the Ed25519 signature was checked for';

/**
 * The start of the log note for a credential that did not verify because
 * the policy pins no ML-DSA key for a did:key it trusts, in the core's words
 * (guard::NOTE_NO_MLDSA_PIN).
 */
export const NOTE_NO_MLDSA_PIN = 'post-quantum checks are on, and the policy pins no ML-DSA key for';

/**
 * The start of the log note for an agent whose grant does not say which
 * ML-DSA key is its own, in the core's words (guard::NOTE_GRANT_NAMES_NO_KEY).
 */
export const NOTE_GRANT_NAMES_NO_KEY = 'a grant does not name the ML-DSA key of';

/** That note for the agent `did`, and the two ways out (the core's words). */
function grantNamesNoKeyNote(did: string): string {
  return (
    `${NOTE_GRANT_NAMES_NO_KEY} ${did}. Have the agent write its line with \`vouch whoami --keys > agent.txt\`, ` +
    'and make its grant or job card again for that line (`vouch delegate --to agent.txt`). Or pin its key here: ' +
    '`vouch trust --mldsa-key agent.txt`. A helper made with 5.1.0 or later needs neither'
  );
}

/** A did:key of an Ed25519 key: plain letters and digits, so safe in a log line. */
const ED25519_DID = /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{44}/;

/** True for this guard's own words about a did:key, whatever the caller sent. */
function isGrantNamesNoKeyNote(note: string): boolean {
  const did = ED25519_DID.exec(note.slice(NOTE_GRANT_NAMES_NO_KEY.length + 1))?.[0];
  return did !== undefined && note === grantNamesNoKeyNote(did);
}

/**
 * The start of the log note for a call or a grant with one signature, where
 * the policy asks for both, in the core's words (guard::NOTE_ONE_SIGNATURE).
 */
export const NOTE_ONE_SIGNATURE = 'this policy asks for two signatures, Ed25519 and ML-DSA, and';

const [ONE_SIGNATURE_CALL, ONE_SIGNATURE_GRANT] = ['the call', 'a grant in its chain'].map(
  (what) =>
    `${NOTE_ONE_SIGNATURE} ${what} has Ed25519 alone. Make the grant and sign the call with Vouch Protocol 5.1.0 or ` +
    'later, which signs with both. To take one signature instead, set credential.requirePostQuantum to false in this policy',
) as [string, string];

/** That note when the call or a grant of its chain carries the Ed25519 proof alone. */
function oneSignatureNote(credential: Record<string, unknown>): string | undefined {
  if (ed25519Alone(credential)) return ONE_SIGNATURE_CALL;
  return chainGrants(credential).some(ed25519Alone) ? ONE_SIGNATURE_GRANT : undefined;
}

/**
 * The first signer below the root whose ML-DSA proof has no key to check it
 * with: this policy pins none, and the grant it signs under names none.
 */
function signerNoGrantNames(
  credential: Record<string, unknown>,
  claimed: string,
  pinned: Policy['trust']['keys'],
): string | undefined {
  const documents = [...chainGrants(credential), credential];
  for (let i = 1; i < documents.length; i++) {
    const signed = documents[i]!;
    const did = signed === credential ? claimed : issuerDid(signed);
    if (did === undefined || ED25519_DID.exec(did)?.[0] !== did || pinned.get(did)?.mldsa) continue;
    const intent = asObj(asObj(documents[i - 1]!.credentialSubject)?.intent);
    if (carriesMldsa(signed) && asObj(intent?.delegateeKeys)?.mldsa === undefined) return did;
  }
  return undefined;
}

/** Why a grant was refused, in the core's words (hybrid::CAUSE_KEY_NOT_KNOWN and hybrid::CAUSE_PROOF_MISSING). */
const CAUSE_KEY_NOT_KNOWN = 'a proof whose key is not known';
const CAUSE_PROOF_MISSING = 'a post-quantum proof is missing';
/** The core's reason when a call has one signature and needs both (decision::REASON_NEEDS_PQ_PROOF). */
const REASON_NEEDS_PQ_PROOF = 'a post-quantum proof is required';

/** The log note when the `spiffe` object cannot say whom it knows, and only a grant says which ML-DSA key an agent has. */
const NOTE_NO_SPIFFE_IDS =
  'only a grant names the ML-DSA key of an agent in this chain, and the spiffe object cannot say whether it knows ' +
  'that agent. Add spiffeIds(did) to the object: it returns the SPIFFE IDs you keep for that agent, or an empty ' +
  "list. Or pin the agent's key in trust.keys";

/**
 * The verifier's reason when a signer this server names itself was checked
 * with no key of the server's own (the core's decision::MISSING_MLDSA_KEY).
 */
const REASON_NAMED_SIGNER = 'missing_mldsa_key';
/** The core's reason when the chain holds and nobody says which ML-DSA key the caller has. */
const REASON_NO_MLDSA_KEY = 'no ML-DSA key to check the post-quantum proof with';

/** The note for the did:key `did` that has no ML-DSA key pinned, and how to pin it. */
function noMldsaPinNote(did: string): string {
  const ed25519 = did.slice('did:key:'.length);
  return (
    `${NOTE_NO_MLDSA_PIN} ${did}: a did:key names only its Ed25519 key. Pin its ML-DSA key in trust.keys: ` +
    `"${did}": {"ed25519": "${ed25519}", "mldsa": "<what vouch whoami --mldsa-key prints on the signer's computer>"}`
  );
}

/** The note when a call let through on its card's pinned owner is not one the card decides. */
const NOTE_NOT_DECIDED_BY_CARD = 'the call is not one the job card decides';

/** The raw bytes of an ML-DSA public key given as a Multikey ("u..."), else undefined. */
function mldsaRaw(key: unknown): Uint8Array | undefined {
  if (typeof key !== 'string' || !key.startsWith('u')) return undefined;
  try {
    const { algorithm, rawKey } = decodeMultikey(key);
    return (MLDSA_ALGORITHMS as readonly string[]).includes(algorithm) ? rawKey : undefined;
  } catch {
    return undefined;
  }
}

/** The grants of a credential's embedded chain, root first. */
function chainGrants(credential: Record<string, unknown>): Record<string, unknown>[] {
  const links = asObj(credential.credentialSubject)?.delegationChain;
  if (!Array.isArray(links)) return [];
  return links.map((link) => asObj(asObj(link)?.parentCredential)).filter((g): g is Record<string, unknown> => g !== undefined);
}

/** The issuer DID of a credential (a text, or an object's `id`), else undefined. */
function issuerDid(credential: Record<string, unknown> | undefined): string | undefined {
  const issuer = credential?.issuer;
  const did = typeof issuer === 'string' ? issuer : asObj(issuer)?.id;
  return typeof did === 'string' && did.startsWith('did:') && did.length > 4 ? did : undefined;
}

/**
 * True when `credential`'s chain starts with a job card whose owner is
 * pinned in `keys` with an ML-DSA key, and the card names that same key
 * (the core's guard::card_owner_pinned). Only such a call may carry the
 * Ed25519 proof alone while post-quantum checks are on: the card itself
 * still needs both proofs, under the owner's pinned keys.
 */
function cardOwnerPinned(credential: Record<string, unknown>, keys: Policy['trust']['keys']): boolean {
  const root = chainGrants(credential)[0];
  const subject = asObj(root?.credentialSubject);
  if (root === undefined || subject === undefined) return false;
  // A card is a root grant: never one under another grant.
  const links = subject.delegationChain;
  if (subject.parentGrantDigest !== undefined || (Array.isArray(links) && links.length > 0)) return false;
  const job = jobOf(root);
  if (job === null) return false;
  let named: Uint8Array | undefined;
  try {
    // The card as the core reads it: one it does not take names no key.
    const read = jobRule<{ card: Record<string, unknown> }>('job.validate', { card: job }).card;
    named = mldsaRaw(read.mldsaPublicKey);
  } catch {
    return false;
  }
  const owner = issuerDid(root);
  const pinned = owner === undefined ? undefined : mldsaRaw(keys.get(owner)?.mldsa);
  if (named === undefined || pinned === undefined || named.length !== pinned.length) return false;
  return named.every((byte, i) => byte === pinned[i]);
}

/** The cryptosuite of each proof a credential carries ('' for one that names none). */
function suitesOf(credential: Record<string, unknown>): string[] {
  const { proof } = credential;
  return (Array.isArray(proof) ? proof : [proof]).map((p) => String(asObj(p)?.cryptosuite ?? ''));
}

/**
 * Whether the policy asks this caller for a post-quantum proof, on its call
 * and on its workload binding. Only under a card from a pinned owner may the
 * Ed25519 proof decide alone; every other call follows the policy. A caller
 * whose ML-DSA key is known, from a pin or from the card or grant it signs
 * under, needs both proofs whatever this says.
 */
function asksPostQuantum(policy: Policy, ownerPinned: boolean): boolean {
  return policy.credential.requirePostQuantum && !ownerPinned;
}

/** True when the credential carries an ML-DSA proof. */
function carriesMldsa(credential: Record<string, unknown>): boolean {
  return suitesOf(credential).some((suite) => suite.startsWith('mldsa'));
}

/** True when every proof the credential carries is an Ed25519 one. */
function ed25519Alone(credential: Record<string, unknown>): boolean {
  const suites = suitesOf(credential);
  return suites.length > 0 && suites.every((suite) => suite === 'eddsa-jcs-2022');
}

/**
 * Decides whether a call may run, from one Policy.
 *
 * @example
 * ```ts
 * import { AgentIdentity, Guard, policyFromObject } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * // The credential carries two signatures, so the pin names both keys.
 * const pin = { ed25519: await agent.signer.getPublicKeyMultikey(), mldsa: agent.signer.publicKeyMLDSAMultikey() };
 * const guard = new Guard(policyFromObject({
 *   version: 1,
 *   target: 'ledger',
 *   trust: { keys: { [agent.did]: pin } },
 *   rules: [{ did: agent.did, allow: [{ action: 'transfer', resource: 'accounts/**' }] }],
 * }));
 * const credential = await agent.sign({
 *   intent: { action: 'transfer', target: 'ledger', resource: 'accounts/7' },
 * });
 * const call = { action: 'transfer', resource: 'accounts/7' };
 * console.log((await guard.check(credential, call)).allowed); // true
 * console.log((await guard.check(credential, call)).reason); // credential already used
 * ```
 */
export class Guard {
  readonly policy: Policy;
  private readonly store: ReplayStore;
  private readonly options: GuardOptions;
  private pending = 0;
  /** The actions whose spending cap rests on the caller's word, said once each. */
  private readonly uncounted = new Set<string>();
  // The replay key each allowed decision marked, to take back when its entry
  // could not be written.
  private readonly marked = new WeakMap<Decision, string>();
  private readonly perHost = new Map<string, number>();
  /** The folder stores of the cards this guard counted for, by store id (a few at most). */
  private readonly folderStores = new Map<string, FileJobStore>();
  private readonly named: Set<string>;
  /** What the core reads to say which callers this policy names one by one, and its answer. */
  private readonly namesDocument: Record<string, unknown>;
  private readonly byName: Set<string>;
  /** The log notes that name a rule of this policy with an except. */
  private readonly fenceNotes: Set<string>;
  /** The trusted heartbeat vitals services' keys, `{DID: Multikey}`. */
  private readonly vitalsServices: Record<string, string>;
  private readonly revokedList: RevokedList | undefined;
  private readonly revokedCount: number;
  /** Where grant epochs are checked against, or undefined when they are not. */
  private readonly epochs: EpochSource | undefined;
  /** Where each decision is recorded, or undefined when recording is off. */
  private readonly recording: Recording | undefined;
  /** Reports this guard's tries under cards that name it, or undefined without an identity. */
  private readonly reporter: TryReporter | undefined;
  /** Refused lines to stderr, said once each, then counted. */
  private readonly denyLines = new RepeatedLines((line) => {
    console.error(line);
  });

  /**
   * @param given a Policy, a policy file, or a policy as an object. Left out:
   *   the file `VOUCH_POLICY` names, else `./vouch-policy.json`.
   * @throws PolicyError the policy cannot protect anything as written, or a
   *   file named for the audit trail cannot be written.
   */
  constructor(given?: Policy | string | Record<string, unknown>, options: GuardOptions = {}) {
    const policy = resolvePolicy(given);
    checkPolicy(policy, options.authoritySource);
    sayNoLivePass(policy);
    this.epochs = guardEpochs(policy, options);
    this.vitalsServices = vitalsKeys(policy);
    this.policy = policy;
    this.options = options;
    if (options.spiffe !== undefined && typeof (options.spiffe as { refusal?: unknown }).refusal !== 'function') {
      throw new PolicyError('spiffe must be a SpiffeBindings');
    }
    if (options.log !== undefined && typeof options.log !== 'boolean' && typeof options.log !== 'function') {
      throw new PolicyError('log must be true, false or a function');
    }
    const registry = options.revocationRegistry;
    if (registry !== undefined && typeof (registry as { isRevoked?: unknown } | null)?.isRevoked !== 'function') {
      throw new PolicyError('revocationRegistry answers isRevoked(did), as RevocationRegistry does');
    }
    if (options.replayStore !== undefined) {
      if (!options.replayStore || typeof (options.replayStore as ReplayStore).checkAndMark !== 'function') {
        throw new PolicyError('replayStore must be a store object; a guard always remembers the credentials it accepts');
      }
      this.store = options.replayStore;
    } else {
      if (policy.network.replayStore !== 'memory') {
        throw new PolicyError(
          'network.replayStore names a Redis store, which this package cannot open by itself: pass a shared store in code (replayStore)',
        );
      }
      this.store = defaultReplayStore();
    }
    // The agents and grants this server revoked for itself. A list that cannot
    // be used stops the start; later it refuses every call.
    this.revokedList = RevokedList.of(policy);
    this.revokedCount = this.revokedList?.atStart() ?? 0;
    this.named = new Set([...policy.trust.issuers, ...policy.trust.keys.keys(), ...policy.trust.roots]);
    this.namesDocument = namesDocument(policy);
    this.byName = new Set(callersByName(this.namesDocument));
    this.fenceNotes = fenceNotes(policy.rules);
    // Where each decision is recorded. A file named on purpose that cannot be
    // written stops the start.
    this.recording = startRecording(policy, options.audit);
    if (options.identity !== undefined) {
      const store = options.jobStore as Partial<TakesReports> | undefined;
      if (typeof store?.report !== 'function') {
        throw new PolicyError(
          'a guard with an identity reports tries to a vitals service: give it jobStore: new VitalsJobStore(url, ...)',
        );
      }
      try {
        this.reporter = new TryReporter(options.identity, store as TakesReports, () => this.now());
      } catch (error) {
        throw new PolicyError((error as Error).message);
      }
    }
  }

  /** Wait until the reports of tries on their way now are sent or given up, for tests and a clean stop. */
  async reportsSent(): Promise<void> {
    await this.reporter?.settle();
  }

  /**
   * The file this guard records each decision in (new in SDK 6.0.0), or null when
   * recording is off. Read it with `vouch history <DID>`.
   */
  get auditPath(): string | null {
    return this.recording?.path ?? null;
  }

  /**
   * Stop an agent, or one grant, at this server, from its next call on (new
   * in SDK 6.0.0). The terminal does the same: `vouch revoke`.
   *
   * `what` is the agent's DID (it stops the agent and everything under it),
   * or a grant: its object, its chain, its JSON text, or its file as
   * `{ file: path }` (it stops that grant and every grant made from it). Text
   * is never read as a file. A grant must hold its issuer's signature,
   * checked with the keys the policy pins or the DID itself. The change goes to
   * this server's revoked list, which every guard reads again for each call.
   * Node only: it changes a file.
   *
   * @throws PolicyError the policy was given in code and names no list,
   *   `what` names no agent or grant, or the list cannot be read or changed.
   *   The list is then as it was.
   */
  revoke(what: RevokeWhat): RevokeResult {
    return revocation('revoke', this.revokedPlace(), what);
  }

  /**
   * Let an agent or a grant in again, from its next call on: what
   * {@link revoke} was given, or the grant's digest that {@link revoked}
   * shows. Something that is not on the list is no error: `changed` is false.
   */
  unrevoke(what: RevokeWhat): RevokeResult {
    return revocation('unrevoke', this.revokedPlace(), what);
  }

  /** What this server has revoked: one entry for each agent (`did`) or grant (`grant`). */
  revoked(): RevokedEntry[] {
    return revokedEntries(this.revokedPlace());
  }

  /** The policy's file, or the list a policy written in code names. */
  private revokedPlace(): RevokedPlace {
    const p = this.policy;
    const file = p.file ?? (p.source.startsWith('<') ? undefined : pathAsWritten(p.source));
    if (file !== undefined) return { policy: file };
    if (this.revokedList !== undefined) return { list: this.revokedList.path };
    return {};
  }

  /** True when this guard checks which workspace each call comes from (`spiffe`). */
  get checksWorkspace(): boolean {
    return this.options.spiffe !== undefined;
  }

  /** One line for a startup log. */
  describe(): string {
    const p = this.policy;
    const issuers = new Set([...p.trust.issuers, ...p.trust.keys.keys()]).size;
    return (
      `target=${p.target ?? '-'}, policy=${p.source}, issuers=${issuers}, roots=${p.trust.roots.length}, ` +
      `chain=${chainRequired(p) || p.trust.roots.length > 0 ? 'required' : 'optional'}, replay=memory` +
      (this.revokedCount > 0 ? `, revoked=${this.revokedCount}` : '')
    );
  }

  /**
   * Decide one call. Never throws; logs exactly one line (to stderr unless
   * `GuardOptions.log` says otherwise).
   */
  async check(credential: unknown, call: Call): Promise<Decision> {
    return this.checked(credential, call);
  }

  /**
   * Decide one call signed with `AgentIdentity.signCall`: `{action,
   * arguments, credential}`, as an object or as its JSON text. The same
   * decision as {@link check}. Run the tool with exactly
   * `request.arguments`: they are the ones the credential signed (their hash
   * is its resource), and the guard checks them against the job card. Never
   * throws.
   *
   * @example
   * ```ts
   * import { AgentIdentity, Guard, MemoryJobStore, policyFromObject } from '@vouch-protocol-official/sdk';
   *
   * const owner = await AgentIdentity.create(undefined, { persist: false });
   * const lead = await AgentIdentity.create(undefined, { persist: false });
   * const store = new MemoryJobStore();
   * const tools = [{ name: 'crm_lookup', arguments: ['customer_id'] }];
   * const card = await owner.jobCard('Look up 20 customers', { to: lead.agentLine, tools, target: 'shop', store, approve: () => true });
   * // The guard pins both of the owner's keys. The card names both of the
   * // lead's, so the guard needs to be told nothing about the lead.
   * const owned = { ed25519: await owner.signer.getPublicKeyMultikey(), mldsa: owner.signer.publicKeyMLDSAMultikey() };
   * const guard = new Guard(policyFromObject({
   *   version: 1, target: 'shop', trust: { roots: [owner.did], keys: { [owner.did]: owned } },
   *   rules: [{ did: '*', allow: [{ action: 'crm_lookup', resource: '**' }] }],
   * }), { jobStore: store, audit: false });
   * const request = await lead.signCall('crm_lookup', { customer_id: 'C1' }, { parentCredential: card });
   * const decision = await guard.checkCall(JSON.stringify(request)); // an object or its JSON text
   * // What else came with the call goes as a second argument, such as the live pass:
   * // await guard.checkCall(request, { livePass }), or for a card counted at a vitals service
   * // await guard.checkCall(request, { livePass: jobPass, sessionProof: proof })
   * console.log(decision.allowed); // true
   * ```
   */
  async checkCall(
    request: unknown,
    more: Omit<Call, 'action' | 'resource' | 'arguments' | 'argumentsAsSent' | 'resourceAsSent'> = {},
  ): Promise<Decision> {
    for (const name of ['action', 'resource', 'arguments', 'argumentsAsSent', 'resourceAsSent']) {
      if (Object.prototype.hasOwnProperty.call(more, name)) {
        throw new TypeError(`checkCall takes ${name} from the request alone`);
      }
    }
    let signed: unknown = request;
    let read: { credential?: unknown; call?: { action: string; resource: string; arguments: Record<string, unknown> }; refusal?: { reason?: unknown; detail?: unknown } };
    try {
      if (signed instanceof Uint8Array) signed = new TextDecoder('utf-8').decode(signed);
      if (typeof signed === 'string') {
        if (signed.length > this.policy.credential.maxBytes * 2) {
          signed = null;
        } else {
          try {
            signed = JSON.parse(signed);
          } catch {
            signed = null;
          }
        }
      }
      read = jobRule('job.readCall', { request: isPlainObject(signed) ? signed : null });
    } catch {
      // A request the core cannot read is refused.
      read = { refusal: { reason: REASON_NOT_READABLE } };
    }
    const asked = read.call;
    if (read.refusal !== undefined || asked === undefined) {
      const reason = typeof read.refusal?.reason === 'string' ? read.refusal.reason : REASON_NOT_READABLE;
      const detail = typeof read.refusal?.detail === 'string' ? read.refusal.detail : undefined;
      const action = isPlainObject(signed) ? signed.action : undefined;
      const call: Call = { ...more, action: typeof action === 'string' ? action : '-', resource: '' };
      return this.refusedEarly(deny(reason, detail), call);
    }
    return this.check(read.credential, {
      ...more,
      action: asked.action,
      resource: asked.resource,
      arguments: asked.arguments,
    });
  }

  /**
   * A refusal given before this guard is asked (a request it cannot read):
   * recorded in the audit trail and logged as one line, as the guard's own
   * refusals are.
   */
  private refusedEarly(decision: Decision, call: Call): Decision {
    const recorded = this.recorded(withHelp(decision), call);
    this.log(recorded, call);
    return recorded;
  }

  /**
   * {@link check}, for an adapter that has more to check. One decision is
   * logged: the final one.
   *
   * @internal
   */
  async checked(credential: unknown, call: Call, extras: CheckExtras = {}): Promise<Decision> {
    if (!telemetryEnabled()) return this.checkCore(credential, call, extras);
    return observe(
      'vouch.guard',
      'guard',
      {
        [ATTR_TRANSPORT]: showableText(call.transport || 'function', '<transport>'),
        [ATTR_TIER]: showableText(call.tier || undefined, '<tier>'),
      },
      async (op) => {
        const decision = await this.checkCore(credential, call, extras);
        // A refused call's action is `<action>`: the caller chose it.
        op.set(ATTR_ACTION, guardAction(call.action, decision.allowed));
        // The detail only when it is one of the fixed ones (an untrusted
        // issuer's detail is the DID it claimed); the issuer only when allowed.
        // A reason that is not one of the guard's fixed reasons (say, one an
        // adapter built from the call) is `refused`, as the core shows it.
        const reason = decision.reason !== undefined && REASONS.includes(decision.reason) ? decision.reason : 'refused';
        op.decision(decision.allowed, reason, fixedDetail(decision.detail));
        // Only a partner the operator named (enableTelemetry(..., { recordRefusedIssuers })).
        if (!decision.allowed) op.set(ATTR_REFUSED_ISSUER, refusedIssuer(decision.issuer));
        if (decision.allowed) {
          op.set(ATTR_RULE_ID, showableText(decision.ruleId || undefined, '<rule>'));
          const passport = decision.passport as { issuer?: unknown; credentialId?: unknown } | undefined;
          op.set(ATTR_DID, showableText(passport?.issuer || undefined, '<did>'));
          op.set(ATTR_CREDENTIAL_ID, showableText(passport?.credentialId, '<credential>'));
        }
        return decision;
      },
    );
  }

  private async checkCore(credential: unknown, call: Call, extras: CheckExtras): Promise<Decision> {
    let decision: Decision;
    let hosts: string[] | undefined;
    try {
      const parsed = parseCredential(credential, this.policy.credential.maxBytes)[0];
      const peeked = parsed ? fetchHosts(parsed, this.named) : [];
      const issuer = parsed ? claimedIssuer(parsed) : undefined;
      const busy = this.take(peeked, issuer !== undefined && this.named.has(issuer));
      if (busy) {
        decision = deny(busy);
      } else {
        hosts = peeked;
        decision = await this.decide(credential, call, extras);
      }
    } catch (error) {
      decision = deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED, {
        note: error instanceof Error ? error.name : typeof error,
      });
    } finally {
      if (hosts !== undefined) this.giveBack(hosts);
    }
    if (!decision.allowed && PASS_GONE.has(String(decision.code ?? codeFor(decision.reason, decision.detail)))) {
      decision = await this.stoppedInstead(credential, decision);
    }
    if (!decision.allowed) decision = withHelp(decision);
    if (this.reporter !== undefined && !decision.allowed) {
      const parsed = typeof credential === 'string' ? safeParsed(credential, this.policy.credential.maxBytes) : credential;
      const asObject = parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : undefined;
      if (asObject !== undefined) this.reporter.note(asObject, call, decision.code);
    }
    const recorded = this.recorded(decision, call);
    const key = this.marked.get(decision);
    if (key !== undefined && !recorded.allowed) {
      // Refused because its entry could not be written: the call never ran,
      // so the credential is left unused, to be sent again. A replay store of
      // your own keeps it marked.
      (this.store as { releaseKey?: (key: string) => void }).releaseKey?.(key);
    }
    decision = recorded;
    this.log(decision, call);
    return decision;
  }

  /**
   * Write the decision to the audit trail, before it goes back. When the
   * policy requires an entry and it could not be written, the answer is a
   * refusal.
   */
  private recorded(decision: Decision, call: Call): Decision {
    const recording = this.recording;
    if (recording === undefined || !(recording.on || recording.required)) return decision;
    if (record(recording, decision, call, () => this.now())) return decision;
    if (!recording.required) return decision;
    const refused: Decision = { allowed: false, reason: REASON_AUDIT_NOT_WRITTEN };
    if (decision.issuer !== undefined) refused.issuer = decision.issuer;
    refused.note = 'audit_not_written';
    const help = helpFor(REASON_AUDIT_NOT_WRITTEN, undefined);
    if (help !== undefined) refused.help = help;
    return refused;
  }

  private take(hosts: string[], trusted: boolean): string | undefined {
    const max = this.policy.network.maxPending;
    const limit = trusted ? max : max - Math.floor(max / 4);
    if (this.pending >= limit) return REASON_BUSY;
    const perHost = this.policy.network.maxPendingPerHost ?? Math.max(1, Math.floor(this.policy.network.workers / 2));
    for (const host of hosts) if ((this.perHost.get(host) ?? 0) >= perHost) return REASON_BUSY_ISSUER;
    this.pending += 1;
    for (const host of hosts) this.perHost.set(host, (this.perHost.get(host) ?? 0) + 1);
    return undefined;
  }

  private giveBack(hosts: string[]): void {
    this.pending -= 1;
    for (const host of hosts) {
      const left = (this.perHost.get(host) ?? 1) - 1;
      if (left > 0) this.perHost.set(host, left);
      else this.perHost.delete(host);
    }
  }

  private now(): Date {
    return this.options.now ? this.options.now() : new Date();
  }

  private async decide(raw: unknown, call: Call, extras: CheckExtras): Promise<Decision> {
    const p = this.policy;
    const target = call.target ?? p.target;
    // A credential that is spent on use is held to the single-use cap.
    const spend = call.consume !== false || extras.singleUse === true;

    // 1. Read the credential.
    const [credential, problem] = parseCredential(raw, p.credential.maxBytes);
    // The core decides on the text as it was received, never on JSON.parse's
    // reading of it (a member named twice, a rounded number).
    const text = typeof raw === 'string' ? raw : undefined;
    if (!credential) return deny(problem ? REASON_NOT_READABLE : REASON_NO_CREDENTIAL, problem);

    // 2. The claimed issuer, before anything is fetched.
    const claimed = claimedIssuer(credential);
    if (claimed === undefined) return deny(REASON_DID_NOT_VERIFY, DETAIL_NO_ISSUER);
    const shown = printable(claimed);
    if (!this.issuerAccepted(claimed, credential)) {
      // With roots, what is missing is a grant, not a line in this server's policy.
      const detail = shown && p.trust.roots.length > 0 ? `${shown}${NO_GRANT}` : shown;
      // The verifier's code for a credential that needs a chain, only when this guard takes
      // delegates and this one came with none.
      const needsChain = delegatesAccepted(p.trust) && !hasChain(credential);
      return deny(REASON_UNTRUSTED_ISSUER, detail, {
        issuer: shown,
        ...(needsChain ? { code: 'delegation_chain_required' as const } : {}),
      });
    }

    // 3. and 4. The claimed intent, lifetime and chain.
    if (call.resourceError !== undefined || typeof call.resource !== 'string') {
      const [kind, ...why] = String(call.resourceError).split(': ');
      // A resource function's '*' involves no template, so its detail names none.
      const fromFunction = kind === 'TemplateError' && why.join(': ') === STAR_FROM_FUNCTION;
      const detail = fromFunction
        ? DETAIL_STAR_FROM_FUNCTION
        : kind === 'TemplateError'
          ? [DETAIL_TEMPLATE, ...why].join(': ')
          : kind === WHOLE_NUMBER_KIND && why.length > 0
            ? [DETAIL_NOT_CANONICAL, ...why].join(': ') // what to fix, in fixed text (resourceProblem)
            : DETAIL_NOT_CANONICAL;
      return deny(REASON_MISMATCH, detail, { issuer: shown, note: kind });
    }
    const subject = asObj(credential.credentialSubject);
    if (call.resourceAsSent !== undefined && asObj(subject?.intent)?.resource === call.resourceAsSent) {
      // Signed for the arguments as they were sent: from here on, that is the
      // one text everything is checked against.
      call = { ...call, resource: call.resourceAsSent };
    } else if (call.arguments !== undefined) {
      // A call under a job card signs the hash of its arguments, under the
      // card's resource. Taken only when the hash is of these very arguments
      // (as sent, or with defaults filled in); the job step checks the card
      // id against the card, on the set that was signed.
      const claimedResource = asObj(subject?.intent)?.resource;
      for (const args of [call.arguments, call.argumentsAsSent]) {
        if (args !== undefined && jobResourceOf(claimedResource, args) !== undefined) {
          call = { ...call, resource: claimedResource as string, arguments: args };
          break;
        }
      }
    }
    let refusal =
      intentMismatch(subject?.intent, call, target) ??
      this.lifetimeRefusal(credential.validFrom, credential.validUntil, spend, false) ??
      this.chainRefusal(claimed, hasChain(credential));
    if (refusal) return withExtra(refusal, { issuer: shown });
    if (p.network.fetchHosts.length > 0) {
      const outside = webHosts(credential, p.trust.keys).filter(
        (h) => !hostListed(h, p.network.fetchHosts),
      );
      if (outside.length > 0) return deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED, { issuer: shown, note: 'host not in fetchHosts' });
    }

    // This server's revoked list: read once, so that the whole call is decided
    // on one reading of it.
    const listed = this.revokedList?.text();

    // 5. The rules on the claimed values (D4). The excepts of the DIDs in its
    // chain wait for step 7, once the chain is verified.
    // A web guard reads the host from the Host header, which the caller picks,
    // so an except holds on every host there.
    const anyHost = call.transport === 'http';
    let rules = p.rules.check(claimed, call.action, target ?? '', call.resource, [], { anyHost });
    const byName = this.callersByName(claimed, credential, call);
    // A call under a card from an owner pinned with the card's ML-DSA key may
    // stand on the Ed25519 proof of an agent whose ML-DSA key nothing here
    // names: the card itself still needs both proofs, and the card's lines
    // must decide the call.
    const ownerPinned = cardOwnerPinned(credential, p.trust.keys);
    // A stricter tier of an agent above the caller holds already here: it says
    // how old a status list may be.
    let tier = this.tier(call, rules, target, claimedChain(credential));
    if (!rules.allow) {
      const [failed, passport] = await this.verified(credential, claimed, tier, text, listed, new Map(), byName, ownerPinned);
      if (!failed) return deny(rules.reason, undefined, { passport, issuer: shown, ...fenceNote(rules) });
      return withExtra(failed, { issuer: shown, note: `${RULES_FIRST}${rules.reason}` });
    }

    // 6. Verify, without marking. `listEnds` keeps, for each status list used,
    // the last moment it counts, to judge it again below.
    const listEnds = new Map<string, bigint>();
    const [failed, passport, issuerKey, issuerMldsaKey, onEd25519] = await this.verified(
      credential,
      claimed,
      tier,
      text,
      listed,
      listEnds,
      byName,
      ownerPinned,
    );
    if (failed) return withExtra(failed, { issuer: shown });
    if (!passport) return deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED, { issuer: shown });

    // 7. The verified values again.
    refusal =
      intentMismatch(passport.intent, call, target) ??
      this.lifetimeRefusal(passport.validFrom, passport.validUntil, spend, true) ??
      this.chainRefusal(passport.issuer as string, ((passport.delegationChain as unknown[]) ?? []).length > 0) ??
      this.grantLifetimeRefusal(passport);
    if (refusal) return withExtra(refusal, { issuer: shown, passport });
    const chain = ((passport.delegationChain as Array<Record<string, unknown>>) ?? [])
      .flatMap((link) => [link?.issuer, link?.subject])
      .filter((did): did is string => typeof did === 'string');
    rules = p.rules.check(passport.issuer as string, call.action, target ?? '', call.resource, chain, { anyHost });
    if (!rules.allow) return deny(rules.reason, undefined, { passport, issuer: shown, ...fenceNote(rules) });
    tier = this.tier(call, rules, target, chain);

    // 8. Freshness for the tier.
    // The last pulse and the authority source's answer are asked for once: the
    // checks after the look-ups reuse them.
    const pulse: { read?: boolean; value?: string } = {};
    const authority: { facts?: AuthorityFacts } = {};
    const fresh =
      (await this.freshness(tier, call, passport, issuerKey, listed, authority, credential)) ??
      this.intentRefusal(tier, credential, passport.issuer as string, listed, pulse);
    if (fresh) return deny(fresh[0], fresh[2], { passport, issuer: shown, note: fresh[1] });

    // Grant epochs, on every tier: each grant that records its delegate's
    // epoch (the last one always) holds the epoch this guard knows.
    const grantLinks = (passport.delegationChain ?? []) as Array<{ subject?: unknown; intent?: unknown }>;
    if (this.epochs && grantLinks.length > 0) {
      const source = thatCounts(this.epochs, listed);
      const epochNote = await grantEpochRefusal(
        grantLinks.map((link) => [link.subject, link.intent] as const),
        (did) => source.epoch(did),
      );
      if (epochNote !== undefined) {
        return deny(REASON_AUTHORITY, DETAIL_GRANT_EPOCH, { passport, issuer: shown, note: epochNote });
      }
    }

    // The DID revocation registry, asked about everybody in the chain.
    if (this.options.revocationRegistry) {
      const refused = await registryRefusal(this.options.revocationRegistry, passport, p.network.fetchBudget);
      if (refused) return deny(refused[0], undefined, { passport, issuer: shown, note: refused[1] });
    }

    // 8b. The caller's mTLS workload must be the one the verified issuer
    // bound itself to.
    let bindingUntil: bigint | undefined;
    if (this.options.spiffe) {
      const pinnedKeys = p.trust.keys.get(passport.issuer as string);
      // Any suite other than Ed25519, required here or on the call, is a
      // post-quantum one: the binding then needs both proofs. An ML-DSA proof
      // on the call counts only when it was checked: under a job card one with
      // no known key is not.
      const checked = proofSuites(credential).filter(
        (suite) => issuerMldsaKey !== undefined || !suite.startsWith('mldsa'),
      );
      const suites = [...p.credential.requireSuites, ...checked];
      const postQuantum = Boolean(
        asksPostQuantum(p, ownerPinned) ||
          suites.some((suite) => suite !== 'eddsa-jcs-2022') ||
          pinnedKeys?.mldsa ||
          pinnedKeys?.slhdsa128,
      );
      const asked = { presented: call.spiffeBinding, postQuantum, issuerKey, issuerMldsaKey };
      const spiffe = this.options.spiffe;
      let detail: string | undefined;
      if (typeof spiffe.refusalUntil === 'function') {
        // The end of the binding that counted, to judge it again below.
        ({ detail, until: bindingUntil } = spiffe.refusalUntil(passport.issuer as string, call.peerSpiffeId, {
          ...asked,
          clock: () => this.now(),
        }));
      } else {
        detail = spiffe.refusal(passport.issuer as string, call.peerSpiffeId, { ...asked, now: this.now() });
      }
      if (detail !== undefined) return deny(REASON_UNTRUSTED_ISSUER, detail, { issuer: shown, passport });
    } else if (call.peerRead === true || (call.peerSpiffeId !== undefined && call.peerSpiffeId !== null)) {
      // The server read the caller's workspace, and nothing here checks it.
      return deny(REASON_UNTRUSTED_ISSUER, DETAIL_NO_WORKSPACE_CHECK, {
        issuer: shown,
        passport,
        note: 'build the guard with spiffe: new SpiffeBindings(...)',
      });
    }

    // An amount given as a function is asked for only now.
    if (typeof call.amount === 'function') {
      try {
        refusal = amountMismatch(passport.intent, await call.amount());
      } catch (error) {
        // It cannot say: refused.
        refusal = deny(REASON_MISMATCH, DETAIL_CALL_AMOUNT, {
          note: error instanceof Error ? error.name : typeof error,
        });
      }
      if (refusal) return withExtra(refusal, { issuer: shown, passport });
    }

    // The look-ups take time, and so does the store: a credential, grant,
    // status list, live pass, authority state, intent seal or workspace
    // binding that ended meanwhile no longer counts. Nothing is fetched again.
    const late = (): Decision | undefined => {
      if (hasEnded(credential, dateToNs(this.now()), p.credential.clockSkew)) {
        return deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED, { issuer: shown, passport, note: NOTE_ENDED });
      }
      const stopped = statusRefusal(credential, listEnds, dateToNs(this.now()));
      if (stopped !== null) return withExtra(verifyRefusal(stopped), { issuer: shown, passport, note: NOTE_LIST_ENDED });
      const again =
        (call.livePass !== undefined && call.livePass !== null
          ? this.sessionRefusal(tier, call, passport.issuer as string, issuerKey, listed, credential)
          : undefined) ??
        (authority.facts !== undefined
          ? this.authorityRefusal(tier, call, passport, issuerKey, listed, authority.facts)
          : undefined) ??
        this.intentRefusal(tier, credential, passport.issuer as string, listed, pulse);
      if (again) return deny(again[0], again[2], { passport, issuer: shown, note: again[1] });
      if (bindingUntil !== undefined && dateToNs(this.now()) > bindingUntil) {
        return deny(REASON_UNTRUSTED_ISSUER, DETAIL_BINDING_INVALID, { issuer: shown, passport });
      }
      return undefined;
    };
    refusal = late();
    if (refusal) return refusal;

    // The job step: the card's lines, after the guard's own rules (they stay
    // the ceiling). The core keeps its order: check, mark, late checks, take,
    // answer.
    const jobDone: Record<string, unknown> = {};
    let job: JobGuardStep | undefined;
    if (maybeJob(credential, call)) {
      job = this.jobStep(credential, call, target ?? '', spend, jobDone, ownerPinned);
      if (job.next === 'done') {
        // A call let through on its card's pinned owner must be one the
        // card's lines decide.
        if (!job.job && ownerPinned) {
          return deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED, { issuer: shown, passport, note: NOTE_NOT_DECIDED_BY_CARD });
        }
        if (!job.job) job = undefined;
        else if (!job.decision?.allowed) return withExtra(jobRefusal(job.decision), { issuer: shown, passport });
      }
      const refused = job === undefined ? undefined : notTaken(credential, call);
      if (refused) return withExtra(jobRefusal(refused), { issuer: shown, passport });
    }

    const allowed: Decision = { allowed: true, passport, ruleId: rules.ruleId, issuer: shown };
    // Where one signature was enough, the decision and the log line say so.
    if (job !== undefined) {
      const notChecked = onEd25519?.mldsaNotChecked ?? [];
      if (onEd25519?.oneSignature.length) allowed.oneSignature = onEd25519.oneSignature;
      if (notChecked.length > 0) {
        allowed.note = `${NOTE_ONLY_ED25519_CHECKED} ${notChecked.map((did) => loggable(did)).join(', ')}`;
      } else if (!carriesMldsa(credential)) allowed.note = NOTE_JOB_CALL_ED25519_ALONE;
    }
    let other = extras.then?.(allowed);
    // Awaited only when it must be, so a check that answers at once stays one step.
    if (other instanceof Promise) other = await other;
    if (other) return other;

    if (job !== undefined) {
      // A call under a job card: the core says what comes next. A call
      // counted at a vitals service gets a last look there once the core says
      // yes, as the guard's last step before the tool runs.
      let counted: JobCheck | undefined;
      for (let round = 0; round < 4; round++) {
        if (job.next === 'done') {
          if (!job.decision?.allowed) return withExtra(jobRefusal(job.decision), { issuer: shown, passport });
          if (counted !== undefined) {
            const looked = await this.lastLook(credential, counted);
            if (looked) return withExtra(looked, { issuer: shown, passport });
          }
          const took = await this.takeLast(extras, allowed, shown, passport);
          if (took) return took;
          if (call.amount === undefined) this.sayUncounted(call, credential);
          return allowed;
        }
        if (job.next === 'mark') {
          const marked = await this.markUsed(credential, allowed, shown, passport);
          if (marked) return marked;
          jobDone.marked = true;
        } else if (job.next === 'late') {
          refusal = late();
          if (refusal) return refusal;
          jobDone.late = true;
        } else if (job.next === 'take') {
          // An entry the policy requires must be writable before a slot or a
          // yes is taken: a call refused for want of one takes nothing, and
          // its credential may be sent again.
          if (this.recording?.required && !auditReady(this.recording)) {
            const key = this.marked.get(allowed);
            if (key !== undefined) (this.store as { releaseKey?: (key: string) => void }).releaseKey?.(key);
            return deny(REASON_AUDIT_NOT_WRITTEN, undefined, { issuer: shown, note: 'audit_not_written' });
          }
          jobDone.taken = await this.jobTake(job, call, credential);
          counted = (job.check ?? {}) as JobCheck;
        } else {
          break;
        }
        job = this.jobStep(credential, call, target ?? '', spend, jobDone, ownerPinned);
      }
      return withExtra(jobRefusal({ allowed: false, code: 'job_store_unavailable', detail: 'the job steps did not end' }), {
        issuer: shown,
        passport,
      });
    }

    // 9. Mark it used, last. A store keeps a key until its credential ends, so
    // its answer counts only up to then.
    if (spend) {
      const marked = await this.markUsed(credential, allowed, shown, passport);
      if (marked) return marked;
      refusal = late();
      if (refusal) return refusal;
    }

    const took = await this.takeLast(extras, allowed, shown, passport);
    if (took) return took;

    // 10. Allow.
    if (call.amount === undefined) this.sayUncounted(call, credential);
    return allowed;
  }

  /**
   * Run the call's `take`, when it has one, as the last step before the yes.
   * A trail that cannot take the entry refuses first, so it takes nothing, and
   * the credential may be sent again.
   */
  private async takeLast(
    extras: CheckExtras,
    allowed: Decision,
    shown: string | undefined,
    passport: Record<string, unknown>,
  ): Promise<Decision | undefined> {
    if (extras.take === undefined) return undefined;
    if (this.recording?.required && !auditReady(this.recording)) {
      const key = this.marked.get(allowed);
      if (key !== undefined) (this.store as { releaseKey?: (key: string) => void }).releaseKey?.(key);
      return deny(REASON_AUDIT_NOT_WRITTEN, undefined, { issuer: shown, note: 'audit_not_written' });
    }
    let refusal = extras.take();
    if (refusal instanceof Promise) refusal = await refusal;
    return refusal ? withExtra({ ...refusal, allowed: false }, { issuer: shown, passport }) : undefined;
  }

  /**
   * Mark a credential used. Every accepted credential is marked, whatever its
   * window, the same way the Python engine's _mark does: the lifetime cap
   * (step 4) keeps every window short enough to remember. The refusal, or
   * undefined for a first use.
   */
  private async markUsed(
    credential: Record<string, unknown>,
    allowed: Decision,
    shown: string | undefined,
    passport: Record<string, unknown>,
  ): Promise<Decision | undefined> {
    let first: unknown;
    try {
      const nowMs = this.now().getTime();
      const replay = replayIdentity(credential, BigInt(nowMs) * 1_000_000n, this.policy.credential.clockSkew);
      first = await this.store.checkAndMark(replay.key, keepUntilMs(replay, credential), nowMs);
      if (first === true) this.marked.set(allowed, replay.key);
    } catch (error) {
      return deny(REASON_DID_NOT_VERIFY, DETAIL_STORE_UNAVAILABLE, {
        issuer: shown,
        passport,
        note: error instanceof Error ? error.name : typeof error,
      });
    }
    if (first === false || first === null || first === undefined) {
      return deny(REASON_ALREADY_USED, undefined, { issuer: shown, passport });
    }
    if (first !== true) {
      return deny(REASON_DID_NOT_VERIFY, DETAIL_STORE_UNAVAILABLE, { issuer: shown, passport, note: typeof first });
    }
    return undefined;
  }

  /** The core's next job step for a verified credential (`job.guard`). */
  private jobStep(
    credential: Record<string, unknown>,
    call: Call,
    target: string,
    spend: boolean,
    done: Record<string, unknown>,
    ownerPinned: boolean,
  ): JobGuardStep {
    try {
      return jobRule<JobGuardStep>('job.guard', {
        credential,
        call: { action: call.action, target, resource: call.resource, arguments: call.arguments ?? {} },
        storeId: this.options.jobStore?.storeId ?? null,
        consume: spend,
        done,
        // credential.requirePostQuantumJobCards, and a call let through on
        // its card's pinned owner: the owners pinned with an ML-DSA key, each
        // with that key.
        ...(this.policy.credential.requirePostQuantumJobCards || ownerPinned
          ? { pinnedOwners: Object.fromEntries([...this.policy.trust.keys].flatMap(([did, k]) => (k.mldsa ? [[did, k.mldsa]] : []))) }
          : {}),
      });
    } catch (error) {
      const detail = `the job card could not be checked: ${error instanceof Error ? error.message : String(error)}`;
      return { next: 'done', job: true, decision: { allowed: false, code: 'job_outside', detail } };
    }
  }

  /**
   * Ask the job store what the core said to ask. Without a `jobStore`, the
   * folder store the card names on this computer (`$VOUCH_DIR/jobs/<store
   * id>`, the one `vouch job` makes), as every other language does. Where
   * there is none (a browser, or no such folder) the call is refused, with
   * nothing counted. A call that is counted already is only asked about a
   * stop. The guard keeps one folder store per store id, so on
   * Windows its folder's access list is asked about once.
   */
  private async jobTake(step: JobGuardStep, call: Call, credential: Record<string, unknown>): Promise<JobTaken> {
    const check = (step.check ?? {}) as JobCheck;
    let store = this.options.jobStore;
    const counters = call[COUNTED];
    if (countsSignedCalls(store)) {
      // A store on another server (a vitals counter) is handed the signed
      // call, which it checks again before it counts. Its last look says
      // whether the job was stopped.
      const { url, vitals, storeId } = store as { url?: unknown; vitals?: unknown; storeId: string };
      const counter = url === undefined ? store : JSON.stringify([url, vitals, storeId]);
      if (counters?.has(counter)) return { answer: 'allowed' };
      try {
        const taken = await store.count(check, call.arguments ?? {}, jobTime(this.now()), {
          credential,
          livePass: call.livePass,
          sessionProof: call.sessionProof,
        });
        if (taken.answer === 'allowed') counters?.add(counter);
        return taken;
      } catch {
        return { answer: 'unavailable' };
      }
    }
    if (store === undefined) {
      const id = String(step.storeId);
      try {
        store = this.folderStores.get(id) ?? new FileJobStore(id);
      } catch {
        return { answer: 'unavailable' };
      }
      if (this.folderStores.size >= 64) this.folderStores.clear();
      this.folderStores.set(id, store as FileJobStore);
    }
    try {
      const counter = store instanceof FileJobStore ? store.folder : store;
      if (step.store === 'free' || counters?.has(counter)) return store.free(check);
      const taken = store.take(check, call.arguments ?? {}, jobTime(this.now()));
      if (taken.answer === 'allowed') counters?.add(counter);
      return taken;
    } catch {
      return { answer: 'unavailable' };
    }
  }

  /**
   * Right before the tool runs, ask a vitals counter whether the job was
   * stopped, or the caller paused, after this call was counted. A stop, a
   * pause, or a counter that cannot answer at this moment, refuses the call. The slot or the yes the count
   * took stays used: a stopped job runs nothing more, and a limit is never
   * passed. Undefined when the call may run.
   */
  private async lastLook(credential: Record<string, unknown>, checked: JobCheck): Promise<Decision | undefined> {
    const store = this.options.jobStore;
    if (!countsSignedCalls(store)) return undefined;
    let said: string;
    try {
      said = await store.lastLook(credential, jobTime(this.now()));
    } catch {
      said = 'unavailable';
    }
    if (said === 'allowed') return undefined;
    if (said === 'stopped' || said === 'paused') return jobRefusal(jobAnswer(checked, { answer: said }));
    return jobRefusal({
      allowed: false,
      code: 'job_store_unavailable',
      detail:
        'The job counter could not be reached right before the tool was to run, so the call was refused. ' +
        'It was counted already.',
    });
  }

  /**
   * A call refused for a job pass that is gone, or out of date, when the job
   * was stopped: the stop is the reason, so the guard says so, the same way
   * every time. The vitals counter's signed look decides; nothing is
   * counted, and an answer other than `stopped` keeps the refusal as it was.
   */
  private async stoppedInstead(credential: unknown, decision: Decision): Promise<Decision> {
    const store = this.options.jobStore;
    const signed = asObj(credential);
    if (!countsSignedCalls(store) || signed === undefined) return decision;
    let said: string;
    try {
      said = await store.lastLook(signed, jobTime(this.now()));
    } catch {
      return decision;
    }
    if (said !== 'stopped') return decision;
    const stopped = jobRefusal(jobAnswer({} as JobCheck, { answer: 'stopped' }));
    const out: Decision = { ...stopped };
    if (decision.issuer !== undefined) out.issuer = decision.issuer;
    if (decision.passport !== undefined) out.passport = decision.passport;
    return out;
  }

  /**
   * Tell the owner, once for each action, that a grant caps what a call spends
   * and nothing tells this guard what that is.
   */
  private sayUncounted(call: Call, credential: Record<string, unknown>): void {
    if (this.uncounted.has(call.action) || this.uncounted.size >= 1000) return;
    const chain = asObj(credential.credentialSubject)?.delegationChain;
    if (!Array.isArray(chain) || !chain.some(capsSpending)) return;
    this.uncounted.add(call.action);
    console.error(
      `Vouch Protocol: a grant caps what ${printable(call.action) ?? 'a call'} may spend, and this guard is not told ` +
        "what a call spends, so it takes the caller's word. Name the argument that holds it: amount: 'amount'",
    );
  }

  private issuerAccepted(claimed: string, credential: Record<string, unknown>): boolean {
    const trust = this.policy.trust;
    return (
      trust.issuers.includes(claimed) ||
      trust.keys.has(claimed) ||
      (delegatesAccepted(trust) && hasChain(credential)) ||
      trust.roots.includes(claimed) ||
      trust.allowAnyIssuer
    );
  }

  private chainRefusal(issuer: string, chained: boolean): Decision | undefined {
    if (chained) return undefined;
    const roots = this.policy.trust.roots;
    if (chainRequired(this.policy) || (roots.length > 0 && !roots.includes(issuer))) {
      return deny(REASON_DID_NOT_VERIFY, DETAIL_CHAIN_REQUIRED);
    }
    return undefined;
  }

  /**
   * credential.maxGrantLifetime, on the verified grants: their windows come
   * from the signed grants, so a forged one has already failed.
   */
  private grantLifetimeRefusal(passport: Record<string, unknown>): Decision | undefined {
    const links = (passport.delegationChain ?? []) as Array<{ validFrom?: unknown; validUntil?: unknown }>;
    const windows = links.map((link) => [link.validFrom, link.validUntil] as const);
    if (grantTooLong(windows, this.policy.credential.maxGrantLifetime) === undefined) return undefined;
    return deny(REASON_DID_NOT_VERIFY, DETAIL_GRANT_LIFETIME);
  }

  private lifetimeRefusal(validFrom: unknown, validUntil: unknown, spend: boolean, strict: boolean): Decision | undefined {
    // The strict protocol-time grammar, to the nanosecond, the same reading
    // the replay store and the Python engine use.
    const from = tryParseProtocolTimeNs(validFrom);
    const until = tryParseProtocolTimeNs(validUntil);
    if (from === null || until === null) return strict ? deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED) : undefined;
    const c = this.policy.credential;
    const limit = spend ? c.maxLifetime : c.maxPresentationLifetime;
    if (until - from > BigInt(Math.round(limit * 1e9))) return deny(REASON_DID_NOT_VERIFY, DETAIL_LIFETIME);
    return undefined;
  }

  /**
   * The tier of a call: its own, else the strictest the rules ask of the
   * caller and of the agents in its chain, else the policy's.
   */
  private tier(call: Call, rules: RuleDecision, target: string | undefined, chain: readonly string[]): string {
    if (call.tier !== undefined) return call.tier;
    const { rules: all, freshness } = this.policy;
    return all.strictestTier(rules.tier, call.action, target ?? '', call.resource, chain, freshness.defaultTier);
  }

  /**
   * The signers of this call that the server names itself: in its policy, in
   * the adapter's own list, or in the SPIFFE bindings it keeps
   * (`spiffeIds(did)` of the `spiffe` object). An object that cannot say whom
   * it knows may know each of them, so no key counts that a grant further down
   * names. The core says so (`callersByName`), for every guard alike.
   */
  private callersByName(claimed: string, credential: Record<string, unknown>, call: Call): string[] {
    const spiffe = this.options.spiffe;
    const given = call.callersByName ?? [];
    const also = (did: string): boolean =>
      given.includes(did) ||
      (spiffe !== undefined && (saysWhomItKnows(spiffe) ? spiffe.spiffeIds(did).length > 0 : true));
    const signers = [...new Set([claimed, ...claimedChain(credential)])];
    const more = signers.filter((did) => !this.byName.has(did) && also(did));
    const known = more.length > 0 ? new Set(callersByName(this.namesDocument, more)) : this.byName;
    return signers.filter((did) => known.has(did));
  }

  private async verified(
    credential: Record<string, unknown>,
    claimed: string,
    tier: string,
    text: string | undefined,
    listed: string | undefined,
    listEnds: Map<string, bigint>,
    byName: readonly string[],
    ownerPinned: boolean,
  ): Promise<[Decision | undefined, Record<string, unknown> | undefined, string | undefined, string?, OnEd25519?]> {
    const p = this.policy;
    const pinned = p.trust.keys;
    // Why a status list was not used, for the log only.
    const unusable: string[] = [];
    // The moment each list handed on becomes older than the tier accepts, and
    // each list's own end.
    const aged = new Map<string, bigint>();
    const ends = new Map<string, bigint>();
    const fetchStatusList = this.statusFetcher(tier, unusable, aged);
    let result;
    const clock = (): bigint => dateToNs(this.now());
    let started = 0n;
    const postQuantum = asksPostQuantum(p, ownerPinned);
    try {
      started = clock();
      // No vouch.verify span here: this guard's span reports the outcome, and
      // a refused call's span tree must not show the action, credential id or
      // issuer the caller wrote. Every date is read from this guard's own clock.
      result = await verifyWithoutSpan(text ?? credential, undefined, p.credential.clockSkew, {
        keyResolver: (did: string) => pinned.get(did)?.ed25519 ?? null,
        mldsaKeyResolver: (did: string) => pinned.get(did)?.mldsa ?? null,
        mldsaPublicKey: pinned.get(claimed)?.mldsa,
        slhdsa128KeyResolver: (did: string) => pinned.get(did)?.slhdsa128 ?? null,
        slhdsa128PublicKey: pinned.get(claimed)?.slhdsa128,
        trustedRoot: chainRoots(p.trust),
        requirePostQuantum: postQuantum,
        requireSuites: p.credential.requireSuites,
        allowDidResolution: p.network.didResolution,
        ...this.didFetchers(),
        checkStatus: p.checks.revocation,
        fetchStatusList,
        replayStore: false,
        maxFetchMs: p.network.fetchBudget * 1000,
        // This engine applies its own chain rule (step 4).
        chainRequiredOutsideRoots: false,
        // This engine decides issuer trust itself (step 2).
        requirePinnedDidKey: false,
        revokedList: listed,
      }, byName, clock, ends, ownerPinned);
    } catch (error) {
      const note = this.unpinnedNote(credential, claimed, postQuantum) ?? (error instanceof Error ? error.name : 'Error');
      return [deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED, { note }), undefined, undefined];
    }
    if (!result.valid || !result.passport) {
      let refusal = verifyRefusal(result.reason);
      // The copy handed on what it may not: say so (see the core's
      // replica_refusal for what each refusal may name).
      if (result.reason === REASON_REPLICA_CHAIN_TOO_LONG) {
        refusal = deny(REASON_DID_NOT_VERIFY, DETAIL_REPLICA, { note: REASON_REPLICA_CHAIN_TOO_LONG });
      }
      // Which proof a grant or a status list was refused over, for the log only.
      const entry = (listed === '' ? this.revokedList?.problem : undefined) ?? result.revokedEntry;
      let note = entry ? `revoked_list:${entry}` : result.cause;
      if (note === undefined && LIST_NOT_USED.includes(refusal.reason ?? '')) {
        note = unusable.find((why) => why !== '' && why !== NOT_ASKED_FOR);
        if (note === undefined && !fetchStatusList) note = NOTHING_FETCHES;
        // The time for the fetches of one check ran out before a list was asked for.
        else if (note === undefined && unusable.includes(NOT_ASKED_FOR)) note = LIST_NOT_FETCHED;
        else if (note === undefined && unusable.length > 0) note = LIST_DOES_NOT_FIT;
      }
      // The log says it ended during the check only when that is why it was refused.
      if ((note === undefined || WINDOW_CAUSES.has(note)) && END_REASONS.has(result.reason ?? '') && !hasEnded(credential, started, p.credential.clockSkew)) {
        note = NOTE_ENDED;
      }
      // The help says which check failed when the verifier's answer shows it
      // (a window refusal only when the signature was checked too).
      const helpCase = verifierHelpCase(result.reason, result.cause);
      // The signed time, which the core gives only when the signature holds.
      const helpTime = result.windowTime;
      // A did:key this policy trusts with no ML-DSA key pinned, while the
      // check needed one: the log says how to pin it. The caller is told no
      // more than before.
      if (refusal.reason === REASON_DID_NOT_VERIFY && refusal.detail === DETAIL_FAILED) {
        if (result.reason === REASON_NAMED_SIGNER) {
          const { spiffe } = this.options;
          const unsaid = spiffe !== undefined && !saysWhomItKnows(spiffe);
          note = unsaid ? NOTE_NO_SPIFFE_IDS : this.namedSignerNote(credential, claimed, byName) ?? note;
        }
        const asked = p.credential.requirePostQuantum;
        note = this.unpinnedNote(credential, claimed, asked) ?? note;
        // Under a pinned owner's card one signature can be enough, so there
        // the note needs that very reason.
        const oneIsWhy = !ownerPinned || result.reason === REASON_NEEDS_PQ_PROOF;
        if (asked && (note === CAUSE_PROOF_MISSING || (note === undefined && oneIsWhy))) note = oneSignatureNote(credential) ?? note;
        if (note === CAUSE_KEY_NOT_KNOWN || (note === undefined && result.reason === REASON_NO_MLDSA_KEY)) {
          const unnamed = signerNoGrantNames(credential, claimed, pinned);
          if (unnamed !== undefined) note = grantNamesNoKeyNote(unnamed);
        }
      }
      return [withExtra(refusal, { note, code: result.code, helpCase, helpTime }), undefined, undefined];
    }
    const passport = result.passport as unknown as Record<string, unknown>;
    if (passport.issuer !== claimed) return [deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED), undefined, undefined];
    for (const [url, end] of [...ends, ...aged]) {
      const kept = listEnds.get(url);
      listEnds.set(url, kept !== undefined && kept < end ? kept : end);
    }
    return [undefined, passport, result.issuerKey, issuerMldsaKeyOf(result), onEd25519Of(result)];
  }

  /**
   * For the server's log, when a credential did not verify: the did:key
   * this policy trusts (the caller, or the owner of the card its chain
   * starts with) that has no ML-DSA key pinned, while the check needed one,
   * and how to pin it (the core's Check::unpinned_note).
   */
  private unpinnedNote(credential: Record<string, unknown>, claimed: string, postQuantum: boolean): string | undefined {
    // Read here, never through the core: a credential that did not verify may
    // hold text the core cannot be handed (half of a letter).
    const needed = postQuantum || carriesMldsa(credential);
    if (!needed) return undefined;
    const owner = issuerDid(chainGrants(credential)[0]);
    const did = [claimed, owner].find(
      (d): d is string =>
        typeof d === 'string' &&
        d.startsWith('did:key:z6Mk') &&
        (this.named.has(d) || this.byName.has(d)) &&
        !this.policy.trust.keys.get(d)?.mldsa,
    );
    return did === undefined ? undefined : noMldsaPinNote(did);
  }

  /**
   * For the server's log: the signer this server names itself, below the first
   * agent of the chain, that has no ML-DSA key pinned here.
   */
  private namedSignerNote(credential: Record<string, unknown>, claimed: string, byName: readonly string[]): string | undefined {
    const below = chainGrants(credential).slice(2).reverse().map(issuerDid);
    const did = [claimed, ...below].find(
      (d): d is string =>
        typeof d === 'string' && d.startsWith('did:key:z6Mk') && byName.includes(d) && !this.policy.trust.keys.get(d)?.mldsa,
    );
    return did === undefined ? undefined : noMldsaPinNote(did);
  }

  /**
   * The DID document and did:webvh log fetches for one check. With
   * network.fetchHosts set, every one of them, a pinned DID's included,
   * stays inside those hosts.
   */
  private didFetchers(): { fetchDidDocument?: JsonFetcher; fetchDidLog?: DidLogFetcher } {
    const hosts = this.policy.network.fetchHosts;
    const base = this.options.didFetch;
    if (hosts.length === 0) return { fetchDidDocument: base };
    const listed = (url: string) => {
      const parsed = new URL(url);
      const host = parsed.hostname.toLowerCase() + (parsed.port ? `:${parsed.port}` : '');
      if (parsed.protocol !== 'https:' || parsed.username !== '' || parsed.password !== '' || !hostListed(host, hosts)) {
        throw new Error('the DID document host is not in network.fetchHosts');
      }
    };
    return {
      fetchDidDocument: async (url: string) => {
        listed(url);
        return base ? base(url) : safeFetchJson(url, { strict: true });
      },
      fetchDidLog: async (url: string) => {
        listed(url);
        return safeFetchBytes(url, { maxBytes: DID_WEBVH_MAX_LOG_BYTES, accept: DID_WEBVH_ACCEPT, framed: true });
      },
    };
  }

  /**
   * The status list fetch for one check. What is wrong with a list goes into
   * `unusable`, and '' for one that came. `aged` gets, for each list handed
   * on, the moment (nanoseconds) it becomes older than the tier accepts.
   */
  private statusFetcher(tier: string, unusable: string[], aged?: Map<string, bigint>): JsonFetcher | undefined {
    const p = this.policy;
    const base = this.options.statusFetch;
    const maxAge = tierOf(p, tier).statusMaxAge;
    const hosts = p.network.fetchHosts;
    if (!base && !p.network.didResolution) return undefined; // offline: the verifier refuses
    const refuse = (why: string): never => {
      unusable.push(why);
      throw new Error(why);
    };
    const fetch = async (url: string) => {
      // Only https, and a host that every URL reader takes for the same one.
      if (!/^https:\/\/[^/?#@\\\s]+([/?#]|$)/i.test(url)) refuse('a status list URL is https with no user name or password');
      const parsed = new URL(url);
      if (hosts.length > 0) {
        const host = parsed.hostname.toLowerCase() + (parsed.port ? `:${parsed.port}` : '');
        if (!hostListed(host, hosts)) refuse('the status list host is not in network.fetchHosts');
      }
      // Said from the start: a fetch that takes too long is given up on.
      const at = unusable.push(LIST_NOT_FETCHED) - 1;
      const document = (
        base ? await base(url) : await safeFetchJson(url, { maxBytes: 5 * 1024 * 1024, maxValues: MAX_LIST_VALUES })
      ) as Record<string, unknown>;
      unusable[at] = '';
      const issued = typeof document?.validFrom === 'string' ? Date.parse(document.validFrom) : NaN;
      // A list with no readable validFrom could be any age, so the tier's
      // statusMaxAge cannot be met.
      if (Number.isNaN(issued)) refuse('the status list has no validFrom, so its age is not known');
      if ((this.now().getTime() - issued) / 1000 > maxAge) {
        refuse('the status list is older than this tier accepts');
      }
      if (aged) {
        const old = BigInt(issued) * 1_000_000n + BigInt(Math.round(maxAge * 1e9));
        const kept = aged.get(url);
        aged.set(url, kept !== undefined && kept < old ? kept : old);
      }
      return document;
    };
    return Object.assign(fetch, { notAskedFor: () => unusable.push(NOT_ASKED_FOR) });
  }

  /** The session part of step 8, at the time now. */
  private sessionRefusal(
    tier: string,
    call: Call,
    issuer: string,
    verifiedKey: string | undefined,
    listed: string | undefined,
    credential?: Record<string, unknown>,
  ): Refused | undefined {
    const p = this.policy;
    const settings = tierOf(p, tier);
    const request: Record<string, unknown> = {
      requireSession: settings.requireSession,
      trustThreshold: settings.trustThreshold,
      livePass: call.livePass ?? null,
      issuer,
      issuerKey: verifiedKey ?? this.issuerKey(issuer) ?? null,
      vitals: this.vitalsServices,
      quorum: p.heartbeat.quorum,
      revokedList: listed,
      now: this.now().toISOString(),
      clockSkewSeconds: p.credential.clockSkew,
    };
    // A call under a card counted at a vitals service needs that card's job
    // pass and a proof by the session key the pass names.
    const job = credential ? jobPassContext(credential) : null;
    if (job) {
      request.job = job;
      request.sessionProof = call.sessionProof ?? null;
      request.call = credential;
    }
    try {
      return askRefusal(core().guardSessionRefusal, request);
    } catch {
      // A vitals service key that cannot be used, or a live pass that cannot be read.
      return [REASON_NO_SESSION, 'live_pass_malformed:ValueError', DETAIL_PASS_FAILED];
    }
  }

  /**
   * Step 8: a LivePass when the tier needs one (or one came), its
   * decayed trust, and the authority checks, decided by the core. The host
   * part is asking the authority source.
   */
  private async freshness(
    tier: string,
    call: Call,
    passport: Record<string, unknown>,
    verifiedKey: string | undefined,
    listed: string | undefined,
    authority: { facts?: AuthorityFacts },
    credential?: Record<string, unknown>,
  ): Promise<Refused | undefined> {
    const issuer = passport.issuer as string;
    const livePass = call.livePass ?? null;
    const session = this.sessionRefusal(tier, call, issuer, verifiedKey, listed, credential);
    if (session) return session;
    const source = thatCounts(this.options.authoritySource, listed);
    if (!source) return undefined;
    const one = Array.isArray(livePass) && livePass.length > 0 ? livePass[0] : livePass;
    let facts: AuthorityFacts;
    try {
      facts = await source(issuer, one ?? undefined);
    } catch (error) {
      return [REASON_AUTHORITY, error instanceof Error ? error.name : 'Error'];
    }
    if (!facts || typeof facts !== 'object') return [REASON_AUTHORITY, 'the authority source gave no answer'];
    authority.facts = facts;
    return this.authorityRefusal(tier, call, passport, verifiedKey, listed, facts);
  }

  /** The authority part of step 8, on the authority source's answer `facts`, at the time now. */
  private authorityRefusal(
    tier: string,
    call: Call,
    passport: Record<string, unknown>,
    verifiedKey: string | undefined,
    listed: string | undefined,
    facts: AuthorityFacts,
  ): Refused | undefined {
    const p = this.policy;
    const settings = tierOf(p, tier);
    const issuer = passport.issuer as string;
    const issuerKey = verifiedKey ?? this.issuerKey(issuer);
    const livePass = call.livePass ?? null;
    const one = Array.isArray(livePass) && livePass.length > 0 ? livePass[0] : livePass;
    const rule = authorityRule(settings);
    const chain = ((passport.delegationChain as Array<Record<string, unknown>>) ?? []).map((link) => ({
      issuer: link?.issuer,
      subject: link?.subject,
    }));
    try {
      return askRefusal(core().guardAuthorityRefusal, {
        tier,
        enforceEpoch: rule.enforceEpoch,
        requireLiveCosign: rule.requireLiveCosign,
        livePass: one,
        issuer,
        issuerKey: issuerKey ?? null,
        chain,
        facts: { ...facts, equivocationKeys: keyTexts(facts.equivocationKeys ?? {}) },
        revokedList: listed,
        now: this.now().toISOString(),
        clockSkewSeconds: p.credential.clockSkew,
      });
    } catch (error) {
      return [REASON_AUTHORITY, coreMessage(error).slice(0, 120)];
    }
  }

  /** The issuer's last pulse, asked for at most once per call. */
  private lastPulseOnce(issuer: string, pulse: { read?: boolean; value?: string }): string | undefined {
    if (!pulse.read) {
      pulse.value = this.options.lastPulse?.(issuer);
      pulse.read = true;
    }
    return pulse.value;
  }

  /**
   * The intent seal check, for a tier whose policy sets intentSealMaxAge
   * (Section 11.9): the credential's escrow receipt must verify under the
   * escrowKey option (with the ML-DSA proof of the key a pin of that key
   * names, unless the policy turns requirePostQuantum off), and its
   * depositedAt must be after the last pulse (when
   * known) and no older than the tier allows. The refusal is "intent not
   * fresh" with the core's intent recheck reason as its note, or
   * `escrow_revoked` for an escrow this server revoked: by the did:key of its
   * key, by the DID its receipt names, or by a DID the policy pins that key for.
   * `pulse` keeps the last pulse once it has been asked for.
   */
  private intentRefusal(
    tier: string,
    credential: Record<string, unknown>,
    issuer: string,
    listed: string | undefined,
    pulse: { read?: boolean; value?: string } = {},
  ): Refused | undefined {
    const maxAge = tierOf(this.policy, tier).intentSealMaxAge;
    if (maxAge === undefined) return undefined;
    const note = (text: string) => (text.length <= 120 ? text : `${text.slice(0, 117)}...`);
    try {
      const key = this.options.escrowKey;
      // No key verifies nothing: the core refuses every receipt.
      const escrow = key === undefined ? '' : Buffer.from(rawEd25519(key, 'escrowKey')).toString('base64');
      // The receipt follows the policy's post-quantum rule; the escrow's
      // ML-DSA key is the one a pin of its Ed25519 key names.
      const own = escrow === '' ? '' : encodeEd25519Public(Buffer.from(escrow, 'base64'));
      const escrowMldsa = [...this.policy.trust.keys.values()].find((pin) => pin.ed25519 === own && pin.mldsa)?.mldsa;
      const reason = ruleCall<{ reason: string | null }>('reasoningRules', {
        fn: 'recheckIntentFreshness',
        requirePostQuantum: this.policy.credential.requirePostQuantum,
        ...(escrowMldsa === undefined ? {} : { escrowMldsaPublicKey: escrowMldsa }),
        credential,
        tier: SEAL_TIER[tier] ?? 4,
        lastPulse: this.lastPulseOnce(issuer, pulse) || NO_PULSE,
        requirement: { requireFreshSeal: true, maxAgeSeconds: Math.trunc(maxAge) },
        now: this.now().toISOString(),
        clockSkewSeconds: this.policy.credential.clockSkew,
        escrowPublicKey: escrow,
      }).reason;
      if (reason) return [REASON_INTENT, note(reason)];
      const named = [...this.policy.trust.keys].filter(([, pin]) => pin.ed25519 === own).map(([did]) => did);
      const subject = credential.credentialSubject as { justification?: { escrowReceipt?: unknown } } | undefined;
      const receipt = subject?.justification?.escrowReceipt;
      return listNames(listed, [`did:key:${own}`, ...named], receipt) ? [REASON_INTENT, 'escrow_revoked'] : undefined;
    } catch (error) {
      return [REASON_INTENT, `intent_recheck_error:${error instanceof Error ? error.name : 'Error'}`];
    }
  }

  /**
   * True when `note` is the missing ML-DSA pin note for a did:key this policy
   * names: the policy's own text, so a log line shows it as written.
   */
  private isUnpinnedNote(note: string, issuer: string | undefined): boolean {
    // The caller's own note names the caller, a did:key of plain letters.
    if (issuer?.startsWith('did:key:z6Mk') && note === noMldsaPinNote(issuer)) return true;
    if (note === ONE_SIGNATURE_CALL || note === ONE_SIGNATURE_GRANT || isGrantNamesNoKeyNote(note)) return true;
    if (!note.startsWith(`${NOTE_NO_MLDSA_PIN} did:key:`)) return false;
    const did = note.slice(NOTE_NO_MLDSA_PIN.length + 1).split(':', 3).join(':');
    return (this.named.has(did) || this.byName.has(did)) && note === noMldsaPinNote(did);
  }

  /** The issuer's pinned key, or the key its did:key carries. */
  private issuerKey(did: string): string | undefined {
    const pinned = this.policy.trust.keys.get(did)?.ed25519;
    if (pinned) return pinned;
    return did.startsWith('did:key:') ? did : undefined;
  }

  private log(decision: Decision, call: Call): void {
    const sink = this.options.log;
    if (sink === false) return;
    let line: string;
    if (decision.allowed) {
      let shown = call.logResource;
      const args = call.logArgs;
      if (shown === undefined && args === undefined) {
        shown = shortResource(call.resource) ?? '-';
      }
      const parts = shown === undefined ? [] : [loggable(cut(shown, 300), 300)];
      if (args !== undefined) parts.push(loggable(args));
      if (decision.note === NOTE_JOB_CALL_ED25519_ALONE || decision.note?.startsWith(NOTE_ONLY_ED25519_CHECKED)) {
        parts.push(`[${decision.note}]`);
      }
      // This server has the caller's post-quantum key from a grant.
      const namedBy = (decision.passport as { keyNamedBy?: unknown } | undefined)?.keyNamedBy;
      if (typeof namedBy === 'string') parts.push(`[key named by ${loggable(namedBy)}]`);
      // What the credential was verified for. A newline in one of these would
      // forge a log line.
      line = `ALLOW  ${decision.issuer ? loggable(decision.issuer) : '-'}  ${loggable(call.action)}  ${parts.join(' ')}`.trimEnd();
    } else {
      // A refused call's claimed issuer, action and resource are the caller's
      // own words, so each is a short digest. An issuer this policy names is
      // the owner's own text. Each part on its own, so that a long detail never
      // hides the reason.
      // The detail and the note are shown only in fixed words.
      const issuer = decision.issuer;
      const named = typeof issuer === 'string' && this.named.has(issuer);
      let detail = loggable(decision.reason ?? '');
      const shownDetail = refusedDetail(decision.reason, decision.detail);
      if (shownDetail) detail += ` (${shownDetail})`;
      // A note about an except names the policy's own rule, so it is the
      // owner's text and is shown as written.
      if (decision.note) {
        const note = this.fenceNotes.has(decision.note) || this.isUnpinnedNote(decision.note, issuer) ? decision.note : refusedNote(decision.note);
        detail += ` [${loggable(note, 400)}]`;
      }
      // The exact code, only when it says more than the reason and the detail do.
      if (decision.code !== undefined && decision.code !== codeFor(decision.reason, decision.detail)) {
        detail += ` code=${decision.code}`;
      }
      const resource = refusedResource(call);
      const action = logDigest(call.action);
      const who = named ? loggable(issuer) : logDigest(issuer);
      line = `DENY   ${who}  ${action}  ${resource}  ${detail}`.trimEnd();
      if (typeof sink !== 'function') {
        this.denyLines.say(who, action, resource, detail, line);
        return;
      }
    }
    if (typeof sink === 'function') {
      try {
        sink(line, decision);
      } catch {
        // A failing log sink never changes or hides the decision.
      }
      return;
    }
    console.error(line);
  }
}

/**
 * Record a refusal an adapter made before asking the guard (a request it
 * could not read, for example) in the guard's audit trail, then log it once,
 * as the guard does its own. When the policy requires an entry and it could
 * not be written, the answer is the refusal `audit not written`. For this
 * package's adapters.
 */
export function recordRefusal(guard: Guard, decision: Decision, call: Call): Decision {
  // With its help and code, as the guard's own refusals have them.
  const { reason, detail } = decision;
  const refused = decision.allowed
    ? decision
    : withExtra(decision, { help: helpFor(reason, detail, decision.helpCase, decision.helpTime), code: codeFor(reason, detail) });
  const final = guard['recorded'](refused, call);
  guard['log'](final, call);
  return final;
}

const cut = (value: string, limit = 160): string => (value.length <= limit ? value : `${value.slice(0, limit - 3)}...`);

/** `value` when it is plain printable text of at most `limit` characters, else a stand-in. */
function loggable(value: unknown, limit = 160): string {
  return typeof value === 'string' && value.length <= limit && /^[\x20-\x7e]*$/.test(value)
    ? value
    : '<unprintable>';
}

/**
 * A refused line's resource: the digest of what the call acts on, and the
 * arguments' digest after it when the adapter gave one (`Call.logArgs`).
 */
function refusedResource(call: Call): string {
  const shown = call.logResource;
  let args = call.logArgs;
  if (args === undefined) return logDigest(shown !== undefined ? shown : call.resource);
  // An adapter's args digest is shown as it is; anything else is digested.
  if (typeof args !== 'string' || !ARGS_DIGEST.test(args)) args = logDigest(args);
  return shown === undefined ? args : `${logDigest(shown)} ${args}`;
}

/**
 * What an allowed log line and an audit entry show a call acts on: the text
 * when it is at most 128 printable characters (letters of any language count;
 * tabs, line breaks and invisible format marks do not), else undefined. The
 * same rule as the core and every SDK (test-vectors/guard-audit, "shown").
 */
export function shortResource(value: unknown): string | undefined {
  return typeof value === 'string' && [...value].length <= 128 && PRINTABLE.test(value) ? value : undefined;
}

/** Letters, marks, numbers, punctuation, symbols and the plain space: what Python's isprintable takes. */
const PRINTABLE = /^[\p{L}\p{M}\p{N}\p{P}\p{S} ]*$/u;

/**
 * A refused line's detail in fixed words, or undefined. The details built from
 * the call or the credential (the claimed issuer, the claimed intent's action
 * or target) are never shown as written. Why the arguments do not fit a
 * resource template is shown: it names only the owner's template and its
 * fields, never an argument's value.
 */
export function refusedDetail(reason: string | undefined, detail: string | undefined): string | undefined {
  if (!detail) return undefined;
  if (detail.startsWith(`${DETAIL_TEMPLATE}: `)) return loggable(cut(detail));
  const fixed = fixedDetail(detail);
  if (fixed !== undefined) return fixed;
  if (reason === REASON_MISMATCH) {
    for (const name of ['intent.action', 'intent.target']) {
      if (detail.startsWith(`${name} is `)) return `${name} differs`;
    }
  }
  if (reason === REASON_UNTRUSTED_ISSUER && detail.endsWith(NO_GRANT)) return NO_GRANT.slice(2);
  return undefined;
}

/**
 * A refused line's note in fixed words. A note is a code, an error's type name
 * (`...Error`), a count, or one of the fixed sentences; any other part of it
 * (which could hold a URL, a DID or other text from the call) is a digest.
 */
export function refusedNote(note: string): string {
  if (FIXED_NOTES.has(note) || ADDED_WORDS.has(note) || CODE.test(note) || TYPE_NAME.test(note)) return note;
  if (note.startsWith(RULES_FIRST) && RULE_REASONS.includes(note.slice(RULES_FIRST.length))) return note;
  const colon = note.indexOf(':');
  if (colon > 0 && CODE.test(note.slice(0, colon))) {
    const head = note.slice(0, colon);
    const tail = note.slice(colon + 1);
    const parts = tail.split(',');
    if (!parts.every((part) => TYPE_NAME.test(part) || COUNT.test(part))) return `${head}:${logDigest(tail)}`;
    // A grant ahead of the epoch the guard knows: the grant's number is
    // whatever its signer wrote, so only the guard's own number is shown.
    if (head === NOTE_AHEAD) {
      const kept = parts.filter((part) => !part.startsWith('grant='));
      return kept.length > 0 ? `${head}:${kept.join(',')}` : head;
    }
    return note;
  }
  return logDigest(note);
}

const NO_GRANT = ', with no grant from a trusted root';
const ARGS_DIGEST = /^args=(?:sha256:[0-9a-f]{16}|-)$/;
const CODE = /^[a-z][a-z0-9_]{0,63}$/;
const TYPE_NAME = /^[A-Z][A-Za-z0-9]{0,47}(?:Error|Exception|Warning)$/;
const COUNT = /^[a-z]{1,16}=[0-9?]{1,20}$/;
const RULES_FIRST = 'rules before verification: ';
const SPIFFE_DETAILS = new Set([
  DETAIL_NO_PEER,
  DETAIL_PEER_MALFORMED,
  DETAIL_TRUST_DOMAIN,
  DETAIL_NO_BINDING,
  DETAIL_BINDING_INVALID,
  DETAIL_SPIFFE_MISMATCH,
]);
/** The notes a refused line shows as written: each is fixed text. */
const FIXED_NOTES = new Set([
  LIST_NOT_FETCHED,
  NOTHING_FETCHES,
  LIST_DOES_NOT_FIT,
  'host not in fetchHosts',
  'build the guard with spiffe: new SpiffeBindings(...)',
  'the authority source gave no answer',
  'the last seen epoch is not a whole number',
  'a status list URL is https with no user name or password',
  'the status list host is not in network.fetchHosts',
  'the status list has no validFrom, so its age is not known',
  'the status list is older than this tier accepts',
  // Which proof of a grant was refused (the core's causes).
  'a proof whose key is not known',
  'did_deactivated',
  "the signer's DID document could not be fetched, so its ML-DSA key is not known",
  'a post-quantum proof is missing',
  // Whether the signature of a credential refused for its time window holds (the core's causes).
  'the signature holds',
  'the signature does not hold',
  NOTE_NO_SPIFFE_IDS,
]);

/** The policy errors a guard is built against. */
/** The epochs a guard checks grants against (see `GuardOptions.epochs`). */
function guardEpochs(policy: Policy, options: GuardOptions): EpochSource | undefined {
  const given = options.epochs;
  if (given !== undefined) {
    if (given === null || typeof (given as { epoch?: unknown }).epoch !== 'function') {
      throw new PolicyError('epochs answers epoch(did), as AuthorityEpochs does');
    }
    return given;
  }
  const source = options.authoritySource;
  if (!source) return undefined;
  if (typeof (source as unknown as { epoch?: unknown }).epoch === 'function') {
    return source as unknown as EpochSource;
  }
  for (const [, tier] of policy.freshness.tiers) {
    if (tier.authority && tier.authority.enforceEpoch) return sourceEpochs(source);
  }
  return undefined;
}

function checkPolicy(policy: Policy, authoritySource: AuthoritySource | undefined): void {
  const trust = policy.trust;
  if (!(trust.issuers.length || trust.keys.size || trust.roots.length || trust.allowAnyIssuer)) {
    throw new PolicyError(
      'the guard needs to know who may call it, and the policy trusts nobody yet: run vouch trust yourcompany.com ' +
        '(or set trust.issuers, trust.keys or trust.roots, or trust.allowAnyIssuer for an open endpoint)',
    );
  }
  if (!policy.rules.ok) throw new PolicyError(`the rules did not load: ${policy.rules.malformedReason}`);
  if (policy.rules.byDid.size === 0) throw new PolicyError('the guard has no rules, so it would refuse every call');
  if (policy.checks.chain === 'required' && trust.roots.length === 0) {
    throw new PolicyError('a chain is required but trust.roots is empty, so nothing says where a chain may start');
  }
  if (trust.acceptDelegates === true && trust.roots.length === 0) throw new PolicyError('accepting delegates needs trust.roots');
  if (policy.credential.maxLifetime < 1 || policy.credential.maxLifetime > 12 * 3600) {
    throw new PolicyError('credential.maxLifetime must be between 1s and 12h, so every accepted credential stays single use');
  }
  const grantLimit = policy.credential.maxGrantLifetime;
  if (grantLimit !== undefined && !(grantLimit >= MIN_GRANT_LIFETIME && grantLimit <= MAX_GRANT_LIFETIME_LIMIT)) {
    throw new PolicyError('credential.maxGrantLifetime must be between 1m and 400d');
  }
  for (const [name, tier] of policy.freshness.tiers) {
    if (!authoritySource && tier.authority && (tier.authority.enforceEpoch || tier.authority.requireLiveCosign)) {
      throw new PolicyError(`freshness tier "${name}" checks authority state but this component has no authority source`);
    }
    if (tier.requireSession && policy.heartbeat.vitals.length === 0) {
      throw new PolicyError(`freshness tier "${name}" requires a session but heartbeat.vitals is empty`);
    }
  }
}

/**
 * Name the tiers that take calls with no live pass although the policy names
 * a vitals service.
 */
function sayNoLivePass(policy: Policy): void {
  if (policy.heartbeat.vitals.length === 0) return;
  const open = TIERS.filter((name) => !tierOf(policy, name).requireSession);
  if (open.length === 0) return;
  console.warn(
    'Vouch Protocol: heartbeat.vitals is set, but these tiers take calls with no live pass, ' +
      `because the policy says "requireSession": false: ${open.join(', ')}`,
  );
}

/**
 * What the session step needs of a call under a card counted at a vitals
 * service (`job.passContext`), or null. A card the core cannot read gives
 * null here: the job step refuses that call.
 */
function jobPassContext(credential: Record<string, unknown>): Record<string, unknown> | null {
  try {
    return jobRule<{ job: Record<string, unknown> | null }>('job.passContext', { credential }).job;
  } catch {
    return null;
  }
}

/**
 * A refusal the core decided: reason and note, and the detail the caller is
 * told when the core gives one (a live pass that is missing, expired, not yet
 * valid, for someone else, or did not verify).
 */
type Refused = [reason: string, note: string, detail?: string];

function askRefusal(fn: (request: string) => string, request: Record<string, unknown>): Refused | undefined {
  const answer = coreJson<{ refusal: { reason: string; note: string; detail?: unknown } | null }>(fn, request);
  if (!answer.refusal) return undefined;
  const { reason, note, detail } = answer.refusal;
  // Only the fixed words the core gives (live_pass_detail).
  return typeof detail === 'string' && PASS_DETAILS.has(detail) ? [reason, note, detail] : [reason, note];
}

/** Equivocation keys as the core reads keys: a did:key or a Multikey. */
function keyTexts(keys: Record<string, EquivocationKey>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [did, key] of Object.entries(keys)) {
    if (typeof key === 'string') out[did] = key;
    else if (key instanceof Uint8Array) out[did] = encodeEd25519Public(key);
    else {
      const jwk = key.export({ format: 'jwk' }) as { x?: string };
      if (jwk.x) out[did] = encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')));
    }
  }
  return out;
}

/**
 * `{vitals DID: Multikey}` for the trusted heartbeat vitals services: a key
 * pinned in trust.keys, or the key a did:key carries.
 *
 * @throws PolicyError a vitals service has no usable key.
 */
function vitalsKeys(policy: Policy): Record<string, string> {
  const out: Record<string, string> = {};
  for (const did of policy.heartbeat.vitals) {
    const pinned = policy.trust.keys.get(did)?.ed25519;
    if (pinned) {
      out[did] = pinned;
      continue;
    }
    if (did.startsWith('did:key:')) {
      let usable = false;
      try {
        usable = decodeMultikey(did.slice('did:key:'.length)).algorithm === 'Ed25519';
      } catch {
        usable = false;
      }
      if (!usable) throw new PolicyError(`heartbeat.vitals: ${did.slice(0, 80)} is not a usable did:key`);
      out[did] = did;
      continue;
    }
    throw new PolicyError(`heartbeat.vitals: ${did.slice(0, 80)} has no key; pin it in trust.keys`);
  }
  return out;
}

function verifyRefusal(reason: string | undefined): Decision {
  if (reason !== undefined && Object.prototype.hasOwnProperty.call(STATUS_REFUSALS, reason)) return deny(STATUS_REFUSALS[reason], REVOKED_HERE[reason]);
  if (reason !== undefined && STORE_FAILURES.has(reason)) return deny(REASON_DID_NOT_VERIFY, DETAIL_STORE_UNAVAILABLE);
  if (typeof reason === 'string') {
    if (reason === 'delegation_expired') return deny(REASON_DID_NOT_VERIFY, DETAIL_GRANT_EXPIRED);
    if (reason === 'delegation_not_yet_valid') return deny(REASON_DID_NOT_VERIFY, DETAIL_GRANT_NOT_YET_VALID);
    if (reason === 'scope_exceeds_parent:time') return deny(REASON_DID_NOT_VERIFY, DETAIL_GRANT_WINDOW);
    if (reason.startsWith('scope_exceeds_parent:')) return deny(REASON_DID_NOT_VERIFY, DETAIL_SCOPE);
    if (reason.startsWith("the chain's starting point") || reason === 'untrusted_principal') {
      return deny(REASON_DID_NOT_VERIFY, DETAIL_CHAIN_UNTRUSTED);
    }
    if (reason === 'delegation_chain_required') return deny(REASON_DID_NOT_VERIFY, DETAIL_CHAIN_REQUIRED);
  }
  return deny(REASON_DID_NOT_VERIFY, DETAIL_FAILED);
}

function intentMismatch(intent: unknown, call: Call, target: string | undefined): Decision | undefined {
  const fields = asObj(intent) ?? {};
  if ('delegatee' in fields) return deny(REASON_MISMATCH, DETAIL_GRANT);
  if (fields.action !== call.action) {
    return deny(REASON_MISMATCH, `intent.action is ${short(fields.action)}, called ${pyRepr(call.action)}`);
  }
  if (target === undefined) return deny(REASON_MISMATCH, DETAIL_NO_TARGET);
  if (fields.target !== target) {
    return deny(REASON_MISMATCH, `intent.target is ${short(fields.target)}, this server is ${pyRepr(target)}`);
  }
  if (fields.resource !== call.resource) return deny(REASON_MISMATCH, DETAIL_RESOURCE);
  if (call.amount !== undefined && call.amount !== null && typeof call.amount !== 'function') {
    return amountMismatch(fields, call.amount);
  }
  return undefined;
}

/** A refusal when `intent` does not state what this call spends, else undefined. */
function amountMismatch(intent: unknown, amount: unknown): Decision | undefined {
  const spends = comparableAmount(amount);
  if (spends === undefined) return deny(REASON_MISMATCH, DETAIL_CALL_AMOUNT);
  if (comparableAmount(asObj(intent)?.amount) !== spends) return deny(REASON_MISMATCH, DETAIL_AMOUNT);
  return undefined;
}

/** Questions one registry may leave unanswered past their deadline before a guard stops asking it. */
const MAX_LEFT_BEHIND = 8;
const leftBehind = new WeakMap<object, number>();

/** One question to a registry, answered within `ms` or refused. */
async function askRevoked(registry: RevocationCheck, did: string, ms: number): Promise<unknown> {
  if ((leftBehind.get(registry) ?? 0) >= MAX_LEFT_BEHIND) {
    throw new RevocationUnavailable('the revocation store still owes earlier answers');
  }
  const answer: unknown = registry.isRevoked(did);
  if (typeof (answer as PromiseLike<unknown> | null)?.then !== 'function') return answer;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let late = false;
  const counted = (by: number) => leftBehind.set(registry, (leftBehind.get(registry) ?? 0) + by);
  const asked = Promise.resolve(answer as PromiseLike<unknown>).finally(() => {
    if (late) counted(-1);
  });
  try {
    return await Promise.race([
      asked,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          late = true;
          counted(1);
          reject(new RevocationUnavailable('the revocation store did not answer in time'));
        }, ms);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** Whether the `spiffe` object (one of your own, perhaps) can say which SPIFFE IDs it keeps for an agent. */
function saysWhomItKnows(spiffe: SpiffeBindings): boolean {
  return typeof (spiffe as { spiffeIds?: unknown }).spiffeIds === 'function';
}

/** The DIDs a credential's delegation chain names, as claimed. */
function claimedChain(credential: Record<string, unknown>): string[] {
  const links = asObj(credential.credentialSubject)?.delegationChain;
  return (Array.isArray(links) ? links : [])
    .flatMap((link) => [asObj(link)?.issuer, asObj(link)?.subject])
    .filter((did): did is string => typeof did === 'string');
}

/**
 * Ask a DID revocation registry about the issuer and every DID in its chain,
 * root first, each once, within `budget` seconds: undefined, or [reason, note].
 */
async function registryRefusal(
  registry: RevocationCheck,
  passport: Record<string, unknown>,
  budget: number,
): Promise<Refused | undefined> {
  const dids = [passport.issuer as string];
  for (const link of (passport.delegationChain ?? []) as Array<Record<string, unknown>>) {
    for (const did of [link?.issuer, link?.subject]) {
      if (typeof did === 'string' && did && !dids.includes(did)) dids.push(did);
    }
  }
  const deadline = performance.now() + budget * 1000;
  try {
    for (const did of dids) {
      const left = deadline - performance.now();
      if (left <= 0) return [REASON_STATUS_UNAVAILABLE, 'revocation_unavailable:budget'];
      const answer = await askRevoked(registry, did, left);
      if (answer === true) return [REASON_REVOKED, 'issuer_revoked'];
      if (answer !== false) return [REASON_STATUS_UNAVAILABLE, 'revocation_unavailable'];
    }
  } catch (error) {
    // An unknown state is not "not revoked".
    const name = error instanceof Error ? error.name : typeof error;
    return [REASON_STATUS_UNAVAILABLE, `revocation_unavailable:${name}`];
  }
  return undefined;
}

/**
 * `value` when it is an amount every guard compares the same way: a finite
 * number (never a boolean) of at most 2^53 - 1 in size, where a double holds
 * every integer exactly. Otherwise undefined.
 */
function comparableAmount(value: unknown): number | undefined {
  if (typeof value !== 'number' || !Number.isFinite(value)) return undefined;
  if (Math.abs(value) > Number.MAX_SAFE_INTEGER) return undefined;
  return value === 0 ? 0 : value;
}

/** A Python-style repr of a string (so details match the Python engine). */
function pyRepr(value: string): string {
  const quote = value.includes("'") && !value.includes('"') ? '"' : "'";
  const body = value.replace(/\\/g, '\\\\').replace(quote === "'" ? /'/g : /"/g, `\\${quote}`).replace(/\n/g, '\\n');
  return `${quote}${body}${quote}`;
}

/** A bounded repr of an unverified value, for a refusal detail. */
function short(value: unknown): string {
  let text: string;
  if (typeof value === 'string') text = pyRepr(value);
  else if (value === undefined || value === null) text = 'None';
  else if (value === true) text = 'True';
  else if (value === false) text = 'False';
  else {
    try {
      text = JSON.stringify(value) ?? String(value);
    } catch {
      text = String(value);
    }
  }
  return text.length <= 80 ? text : `${text.slice(0, 77)}...`;
}

function asObj(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : undefined;
}

/** True when the grant in a verified delegation link sets `maxSpend`. */
function capsSpending(link: unknown): boolean {
  const subject = asObj(asObj(asObj(link)?.parentCredential)?.credentialSubject);
  const cap = asObj(asObj(subject?.intent)?.policy)?.maxSpend;
  return cap !== undefined && cap !== null;
}

function hasChain(credential: Record<string, unknown>): boolean {
  const chain = asObj(credential.credentialSubject)?.delegationChain;
  return Array.isArray(chain) && chain.length > 0;
}

function claimedIssuer(credential: Record<string, unknown>): string | undefined {
  let issuer = credential.issuer;
  if (asObj(issuer)) issuer = (issuer as Record<string, unknown>).id;
  return typeof issuer === 'string' && issuer.length > 0 ? issuer : undefined;
}

function printable(value: string): string | undefined {
  return value.length <= 256 && /^[\x21-\x7e¡-￿]+$/u.test(value) && !/[\p{C}\p{Z}]/u.test(value) ? value : undefined;
}

/** `[credential, undefined]` or `[undefined, fixed detail]`. */
/** The credential; or neither, when none was sent; or a fixed detail, when what was sent cannot be used. */
function parseCredential(raw: unknown, maxBytes: number): [Record<string, unknown> | undefined, string | undefined] {
  if (raw === undefined || raw === null || raw === '') return [undefined, undefined];
  let value: unknown = raw;
  if (typeof raw === 'string') {
    if (Buffer.byteLength(raw, 'utf8') > maxBytes) return [undefined, DETAIL_TOO_LARGE];
    if (textTooDeep(raw, MAX_NESTING)) return [undefined, DETAIL_TOO_DEEP];
    try {
      value = JSON.parse(raw);
    } catch {
      return [undefined, DETAIL_NOT_JSON];
    }
    if (!allFinite(value)) return [undefined, DETAIL_NOT_JSON];
  } else if (typeof raw === 'object') {
    if (valueTooDeep(raw, MAX_NESTING)) return [undefined, DETAIL_TOO_DEEP];
    let text: string | undefined;
    try {
      text = allFinite(raw) ? JSON.stringify(raw) : undefined;
    } catch {
      text = undefined;
    }
    if (text === undefined) return [undefined, DETAIL_NOT_OBJECT];
    if (Buffer.byteLength(text, 'utf8') > maxBytes) return [undefined, DETAIL_TOO_LARGE];
  } else {
    return [undefined, DETAIL_NOT_OBJECT];
  }
  const obj = asObj(value);
  return obj ? [obj, undefined] : [undefined, DETAIL_NOT_OBJECT];
}

function textTooDeep(text: string, limit: number): boolean {
  let depth = 0;
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    if (inString) {
      if (ch === 0x5c) i++;
      else if (ch === 0x22) inString = false;
      continue;
    }
    if (ch === 0x22) inString = true;
    else if (ch === 0x5b || ch === 0x7b) {
      if (++depth > limit) return true;
    } else if (ch === 0x5d || ch === 0x7d) depth--;
  }
  return false;
}

/** False when a number in it is too large for a double: it has no canonical form. */
function allFinite(value: unknown): boolean {
  const stack: unknown[] = [value];
  while (stack.length > 0) {
    const node = stack.pop();
    if (typeof node === 'number' && !Number.isFinite(node)) return false;
    if (node !== null && typeof node === 'object') {
      for (const child of Array.isArray(node) ? node : Object.values(node)) stack.push(child);
    }
  }
  return true;
}

function valueTooDeep(value: unknown, limit: number): boolean {
  const stack: Array<[unknown, number]> = [[value, 1]];
  while (stack.length > 0) {
    const [node, depth] = stack.pop() as [unknown, number];
    if (node === null || typeof node !== 'object') continue;
    if (depth > limit) return true;
    for (const child of Array.isArray(node) ? node : Object.values(node as object)) {
      if (child !== null && typeof child === 'object') stack.push([child, depth + 1]);
    }
  }
  return false;
}

function didWebHost(did: unknown, pinned: { has(did: string): boolean }): string | undefined {
  if (typeof did !== 'string' || pinned.has(did)) return undefined;
  if (!did.startsWith('did:web:') && !did.startsWith('did:webvh:')) return undefined;
  const parts = did.split(':');
  const host = did.startsWith('did:webvh:') ? parts[3] : parts[2];
  if (!host) return undefined;
  try {
    return decodeURIComponent(host).toLowerCase();
  } catch {
    return undefined;
  }
}

/**
 * An authority or epoch source without what an authority on this server's own
 * revoked list (`listed`, undefined when it has none) said. Every `AuthorityEpochs` it asks leaves that
 * out. A source that keeps its epochs elsewhere can have a method
 * `withoutRevoked(isRevoked)` that returns it without them.
 */
function thatCounts<T extends AuthoritySource | EpochSource | undefined>(source: T, listed: string | undefined): T {
  if (!source) return source;
  const isRevoked = (did: string) => listed !== undefined && listNames(listed, [did]);
  const without = listed === undefined ? undefined : (source as Partial<EpochSource>).withoutRevoked;
  const asked = typeof without === 'function' ? without.call(source, isRevoked) : source;
  const within = async (ask: () => unknown) => {
    let asking = true;
    try {
      // A promise that is made only when somebody waits for it asks in here too.
      return await epochsLeftOut().run((did) => asking && isRevoked(did), async () => await ask());
    } finally {
      asking = false; // work the source left running is asked for no call
    }
  };
  return Object.assign(
    (issuer: string, livePass: unknown) => within(() => (asked as AuthoritySource)(issuer, livePass)),
    { epoch: (did: string) => within(() => (asked as EpochSource).epoch(did)) },
  ) as unknown as T;
}

function hostGroup(host: string): string {
  const name = host.includes(':') ? host.split(':', 1)[0] : host;
  if (/^[\d.]+$/.test(name)) return name;
  const labels = name.split('.').filter(Boolean);
  return labels.slice(-2).join('.') || name;
}

/**
 * True when `host` (lower case, with its port when it has one) is in
 * `network.fetchHosts` exactly. A name with no port and the same name on port
 * 443 are one host; a subdomain or any other port is a different one.
 */
function hostListed(host: string, hosts: readonly string[]): boolean {
  if (hosts.includes(host)) return true;
  if (host.endsWith(':443')) return hosts.includes(host.slice(0, -4));
  return hosts.includes(`${host}:443`);
}

/** The claimed issuer, then each delegation link's issuer and subject. */
function credentialDids(credential: Record<string, unknown>): unknown[] {
  const dids: unknown[] = [claimedIssuer(credential)];
  const chain = asObj(credential.credentialSubject)?.delegationChain;
  if (Array.isArray(chain)) for (const link of chain) dids.push(asObj(link)?.issuer, asObj(link)?.subject);
  return dids;
}

/** Every did:web host a check of `credential` may fetch from, exactly as it would be fetched. */
function webHosts(credential: Record<string, unknown>, pinned: { has(did: string): boolean }): string[] {
  const out = new Set<string>();
  for (const did of credentialDids(credential)) {
    const host = didWebHost(did, pinned);
    if (host) out.add(host);
  }
  return [...out];
}

/** The busy-limit keys for a check of `credential`: a named DID's host as itself, any other by group. */
function fetchHosts(credential: Record<string, unknown>, named: Set<string>, pinned: { has(did: string): boolean } = new Set<string>()): string[] {
  const out = new Set<string>();
  for (const did of credentialDids(credential)) {
    const host = didWebHost(did, pinned);
    if (host) out.add(typeof did === 'string' && named.has(did) ? host : hostGroup(host));
  }
  return [...out];
}

export { PolicyError } from '../policy';

function safeParsed(raw: string, maxBytes: number): unknown {
  try {
    return parseCredential(raw, maxBytes)[0];
  } catch {
    return undefined;
  }
}
