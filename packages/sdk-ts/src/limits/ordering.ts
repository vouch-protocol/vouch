/**
 * Which record came first, shown by a public log (new in 6.0.0),
 * as `vouch.profiles.pacing.ordering` does it in Python. The rules, and
 * every reason, are the Rust core's. Records are JSON objects. An error is a
 * refusal.
 *
 * A log is `{ publicKey, logId, head }`. Give it `mldsaPublicKey`, the log's
 * ML-DSA key as a "u" Multikey, and its heads need both signatures.
 * `requirePostQuantum` is read as for a check. Both are new in 6.1.0.
 */

import { ask, askAll, type Json } from './rules';

/**
 * Why the verifier holds no usable head of its own for this log, or null
 * when it does.
 *
 * @example
 * ```ts
 * import { logHeadFailure } from '@vouch-protocol-official/sdk';
 *
 * const log = { logId: 'log-1', publicKey: null, head: null };
 * console.log(logHeadFailure(log)); // a reason: no head is held
 * ```
 */
export function logHeadFailure(log: Json): string | null {
  return ask('ordering.headFailure', { log }, 'reason', 's?');
}

/**
 * The log size the verifier's own trusted head proves, or null.
 *
 * @example
 * ```ts
 * import { logCurrentSize } from '@vouch-protocol-official/sdk';
 *
 * const log = { logId: 'log-1', publicKey: null, head: null };
 * console.log(logCurrentSize(log)); // null
 * ```
 */
export function logCurrentSize(log: Json): number | null {
  return ask('ordering.currentSize', { log }, 'size', 'i?');
}

export interface VerifiedLogHeadOptions {
  log: Json;
  treeHead: unknown;
}

/**
 * A tree head's subject when this log signed it, or null.
 *
 * @example
 * ```ts
 * import { verifiedLogHead } from '@vouch-protocol-official/sdk';
 *
 * const log = { logId: 'log-1', publicKey: null, head: null };
 * console.log(verifiedLogHead({ log, treeHead: {} })); // null
 * ```
 */
export function verifiedLogHead(options: VerifiedLogHeadOptions): Json | null {
  return ask('ordering.verifiedHead', { ...options }, 'subject', 'o?');
}

export interface ConsistentWithLogHeadOptions {
  log: Json;
  treeHead: unknown;
  proof: unknown;
}

/**
 * True when the tree head describes a prefix of the verifier's own head.
 *
 * @example
 * ```ts
 * import { consistentWithLogHead } from '@vouch-protocol-official/sdk';
 *
 * const log = { logId: 'log-1', publicKey: null, head: null };
 * console.log(consistentWithLogHead({ log, treeHead: {}, proof: null })); // false
 * ```
 */
export function consistentWithLogHead(options: ConsistentWithLogHeadOptions): boolean {
  return ask('ordering.consistentWithHead', { ...options }, 'consistent', 'b');
}

export interface LogEvidenceOptions {
  logDigests: readonly string[];
  index: number;
  treeHead: Json;
  trustedHead?: Json | null;
  entry?: unknown;
}

/**
 * The inclusion evidence for the entry at `index`.
 *
 * @example
 * ```ts
 * import { logEvidence, contentKey } from '@vouch-protocol-official/sdk';
 *
 * const digest = contentKey({ id: 'a' })!;
 * const treeHead = { credentialSubject: { treeSize: 1 } };
 * console.log(logEvidence({ logDigests: [digest], index: 0, treeHead }));
 * ```
 */
export function logEvidence(options: LogEvidenceOptions): Json {
  return ask('ordering.logEvidence', { ...options }, 'evidence', 'o');
}

export interface ScanEvidenceOptions {
  logDigests: readonly string[];
  entries: readonly unknown[];
  treeHead: Json;
  trustedHead?: Json | null;
  everyIndex?: boolean;
}

/**
 * Evidence for every record in a scan of the log, the first index of each
 * winning.
 *
 * @example
 * ```ts
 * import { scanEvidence } from '@vouch-protocol-official/sdk';
 *
 * const treeHead = { credentialSubject: { treeSize: 0 } };
 * console.log(scanEvidence({ logDigests: [], entries: [], treeHead })); // {}
 * ```
 */
export function scanEvidence(options: ScanEvidenceOptions): Json {
  return ask('ordering.scanEvidence', { ...options }, 'evidence', 'o');
}

/**
 * The JSON object a log entry stands for, or null when it is not one.
 *
 * @example
 * ```ts
 * import { recordFromEntry } from '@vouch-protocol-official/sdk';
 *
 * console.log(recordFromEntry('{"id": "a"}')); // { id: 'a' }
 * ```
 */
export function recordFromEntry(entry: unknown): Json | null {
  return ask('ordering.asRecord', { entry }, 'record', 'o?');
}

/**
 * True when the verifier holds a log entry in a form it cannot read as what
 * it is.
 *
 * @example
 * ```ts
 * import { isOpaqueEntry } from '@vouch-protocol-official/sdk';
 *
 * console.log(isOpaqueEntry({ id: 'a' })); // false
 * ```
 */
export function isOpaqueEntry(entry: unknown): boolean {
  return ask('ordering.isOpaque', { entry }, 'opaque', 'b');
}

/**
 * A record with every proof `@context` equal to the document's own removed.
 *
 * @example
 * ```ts
 * import { signedForm } from '@vouch-protocol-official/sdk';
 *
 * console.log(signedForm({ id: 'a' })); // { id: 'a' }
 * ```
 */
export function signedForm(record: unknown): unknown {
  return ask('ordering.signedForm', { record }, 'record', 'a');
}

/**
 * The key that gives a record its place in the log.
 *
 * @example
 * ```ts
 * import { positionKey } from '@vouch-protocol-official/sdk';
 *
 * console.log(positionKey({ id: 'a' }));
 * ```
 */
export function positionKey(record: unknown): string | null {
  return ask('ordering.positionKey', { record }, 'key', 's?');
}

/**
 * A record's identity: the digest of its canonical JSON without its proof.
 *
 * @example
 * ```ts
 * import { contentKey } from '@vouch-protocol-official/sdk';
 *
 * console.log(contentKey({ id: 'a' }));
 * ```
 */
export function contentKey(record: unknown): string | null {
  return ask('ordering.contentKey', { record }, 'key', 's?');
}

export interface ProvenPositionsOptions {
  log: Json;
  entry: unknown;
  evidence: unknown;
}

/**
 * Every index at which the entry, in any of its forms, is proven to sit in
 * the log.
 *
 * @example
 * ```ts
 * import { provenPositions } from '@vouch-protocol-official/sdk';
 *
 * const log = { logId: 'log-1', publicKey: null, head: null };
 * console.log(provenPositions({ log, entry: { id: 'a' }, evidence: {} })); // []
 * ```
 */
export function provenPositions(options: ProvenPositionsOptions): unknown[] {
  return ask('ordering.provenPositions', { ...options }, 'positions', 'la');
}

export interface ProvePositionOptions {
  log: Json;
  record: unknown;
  evidence: unknown;
}

/**
 * The first position of a record proven to be in the trusted log, or null.
 *
 * @example
 * ```ts
 * import { provePosition } from '@vouch-protocol-official/sdk';
 *
 * const log = { logId: 'log-1', publicKey: null, head: null };
 * console.log(provePosition({ log, record: { id: 'a' }, evidence: {} })); // null
 * ```
 */
export function provePosition(options: ProvePositionOptions): Json | null {
  return ask('ordering.provePosition', { ...options }, 'position', 'o?');
}

export interface ReadLogOptions {
  log: Json;
  entries: unknown;
  digestEntries?: readonly number[];
}

/**
 * The verifier's own read of the whole log, or the reason it cannot be
 * built.
 *
 * @example
 * ```ts
 * import { readLog } from '@vouch-protocol-official/sdk';
 *
 * const log = { logId: 'log-1', publicKey: null, head: null };
 * console.log(readLog({ log, entries: null }).reason); // a reason: no head is held
 * ```
 */
export function readLog(options: ReadLogOptions): Json {
  return askAll('ordering.readLog', { ...options }, { reason: 's?', index: 'i?', size: 'i?', loggedBy: 'a', opaque: 'a', firstIndexes: 'a' });
}

export interface AssertedIndexOptions {
  subject: unknown;
  field?: string | null;
}

/**
 * A log index the signer wrote, when it is a whole number of zero or more.
 *
 * @example
 * ```ts
 * import { assertedIndex } from '@vouch-protocol-official/sdk';
 *
 * console.log(assertedIndex({ subject: { logIndex: 3 } })); // 3
 * ```
 */
export function assertedIndex(options: AssertedIndexOptions): number | null {
  return ask('ordering.assertedIndex', { ...options }, 'index', 'i?');
}

export interface ClaimedIndexConflictsOptions {
  subject: unknown;
  proven: number;
  field?: string | null;
}

/**
 * True when a record names a log index and it is not the proven one.
 *
 * @example
 * ```ts
 * import { claimedIndexConflicts } from '@vouch-protocol-official/sdk';
 *
 * console.log(claimedIndexConflicts({ subject: { logIndex: 3 }, proven: 4 })); // true
 * ```
 */
export function claimedIndexConflicts(options: ClaimedIndexConflictsOptions): boolean {
  return ask('ordering.claimedIndexConflicts', { ...options }, 'conflicts', 'b');
}

export interface EvidenceForOptions {
  evidence: unknown;
  record: unknown;
}

/**
 * The evidence filed for a record, found by its position key.
 *
 * @example
 * ```ts
 * import { evidenceFor } from '@vouch-protocol-official/sdk';
 *
 * console.log(evidenceFor({ evidence: {}, record: { id: 'a' } })); // null
 * ```
 */
export function evidenceFor(options: EvidenceForOptions): unknown {
  return ask('ordering.evidenceFor', { ...options }, 'evidence', 'a');
}
