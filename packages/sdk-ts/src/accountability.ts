// The audit trail, the public log, outcomes and an agent's history, over the
// Rust core. Each function takes one object and answers with one. A member
// that is a signed record ("commitment", "treeHead" ...) may be given as the
// object or as its JSON text. A signer is {did, verificationMethod, created,
// seed}, the seed in standard base64. A request that cannot be used, or a rule
// that refuses to sign, throws.

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { ruleCall } from './core';
import { LOCK_WAIT_MS, takeTrailLock, trailFileIo } from './trail-lock';
import { accountability, asText, type Answer, type Params } from './records';

export type { Answer, Params } from './records';

/**
 * Takes {"document", "publicKey"}: is a signed export whole and signed by this key?
 *
 * @example
 * ```ts
 * import * as fs from 'node:fs';
 * import * as os from 'node:os';
 * import * as path from 'node:path';
 * import { generateIdentity, AuditTrail, verifyExport } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-'));
 * const trail = new AuditTrail(path.join(folder, 'audit.jsonl'));
 * trail.append({ action: 'read_file' });
 * const { document } = trail.signedExport(signer);
 * console.log(verifyExport({ document, publicKey: keys.publicKeyMultikey }).ok); // true
 * ```
 */
export function verifyExport(params: Params): Answer {
  return accountability('verifyExport', params);
}

/**
 * Takes {"signer", "reviewer", "actionRef", "decision", "note"?, "reviewedAt"?}: record that a person looked.
 *
 * @example
 * ```ts
 * import { generateIdentity, buildOversight } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const { document } = buildOversight({ signer, reviewer: 'did:web:reviewer.example', actionRef: 'urn:uuid:1', decision: 'approved' });
 * ```
 */
export function buildOversight(params: Params): Answer {
  return accountability('buildOversight', params);
}

/**
 * Takes {"document", "publicKey"}: is it signed by this key?
 *
 * @example
 * ```ts
 * import { generateIdentity, buildOversight, verifyOversight } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const { document } = buildOversight({ signer, reviewer: 'did:web:reviewer.example', actionRef: 'urn:uuid:1', decision: 'approved' });
 * console.log(verifyOversight({ document, publicKey: keys.publicKeyMultikey }).ok); // true
 * ```
 */
export function verifyOversight(params: Params): Answer {
  return accountability('verifyOversight', params);
}

/**
 * Takes {"entry" | "entryText" | "entryBytes"}: the digest a public log keeps.
 *
 * @example
 * ```ts
 * import { entryDigest } from '@vouch-protocol-official/sdk';
 * const { digest } = entryDigest({ entryText: 'first entry' });
 * console.log(digest);
 * ```
 */
export function entryDigest(params: Params): Answer {
  return accountability('entryDigest', params);
}

/**
 * Takes {"digests"}: the root of the log.
 *
 * @example
 * ```ts
 * import { entryDigest, logRoot } from '@vouch-protocol-official/sdk';
 * const digests = ['first', 'second'].map((entryText) => entryDigest({ entryText }).digest);
 * const { rootHash, treeSize } = logRoot({ digests });
 * console.log(rootHash, treeSize); // treeSize is 2
 * ```
 */
export function logRoot(params: Params): Answer {
  return accountability('logRoot', params);
}

/**
 * Takes {"digests", "index", "treeSize"?}: that an entry is in the log.
 *
 * @example
 * ```ts
 * import { entryDigest, inclusionProof } from '@vouch-protocol-official/sdk';
 * const digests = ['first', 'second'].map((entryText) => entryDigest({ entryText }).digest);
 * console.log(inclusionProof({ digests, index: 0 }).proof);
 * ```
 */
export function inclusionProof(params: Params): Answer {
  return accountability('inclusionProof', params);
}

/**
 * Takes {"digests", "oldSize"}: that nothing was taken out of the log.
 *
 * @example
 * ```ts
 * import { entryDigest, consistencyProof } from '@vouch-protocol-official/sdk';
 * const digests = ['first', 'second'].map((entryText) => entryDigest({ entryText }).digest);
 * console.log(consistencyProof({ digests, oldSize: 1 }).proof);
 * ```
 */
export function consistencyProof(params: Params): Answer {
  return accountability('consistencyProof', params);
}

/**
 * Takes {"digests", "logId", "signer"}: the log signs where it stands.
 *
 * @example
 * ```ts
 * import { generateIdentity, entryDigest, signTreeHead } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const digests = ['first', 'second'].map((entryText) => entryDigest({ entryText }).digest);
 * const { document: treeHead } = signTreeHead({ digests, logId: 'my-log', signer });
 * ```
 */
export function signTreeHead(params: Params): Answer {
  return accountability('signTreeHead', params);
}

/**
 * Takes {"treeHead", "logPublicKey", "logId"?}.
 *
 * @example
 * ```ts
 * import { generateIdentity, entryDigest, signTreeHead, verifyTreeHead } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const digests = ['first', 'second'].map((entryText) => entryDigest({ entryText }).digest);
 * const { document: treeHead } = signTreeHead({ digests, logId: 'my-log', signer });
 * console.log(verifyTreeHead({ treeHead, logPublicKey: keys.publicKeyMultikey }).ok); // true
 * ```
 */
export function verifyTreeHead(params: Params): Answer {
  return accountability('verifyTreeHead', params);
}

/**
 * Takes {"entry", "index", "treeHead", "proof", "logPublicKey", "logId"?}.
 *
 * @example
 * ```ts
 * import { generateIdentity, entryDigest, signTreeHead, inclusionProof, checkInclusion } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const digests = ['first', 'second'].map((entryText) => entryDigest({ entryText }).digest);
 * const { document: treeHead } = signTreeHead({ digests, logId: 'my-log', signer });
 * const { proof } = inclusionProof({ digests, index: 0 });
 * console.log(checkInclusion({ entryText: 'first', index: 0, treeHead, proof, logPublicKey: keys.publicKeyMultikey }).ok); // true
 * ```
 */
export function checkInclusion(params: Params): Answer {
  return accountability('checkInclusion', params);
}

/**
 * Takes {"oldHead", "newHead", "proof", "logPublicKey", "logId"?}.
 *
 * @example
 * ```ts
 * import { generateIdentity, entryDigest, signTreeHead, consistencyProof, checkConsistency } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const digests = ['first', 'second'].map((entryText) => entryDigest({ entryText }).digest);
 * const oldHead = signTreeHead({ digests: digests.slice(0, 1), logId: 'my-log', signer }).document;
 * const newHead = signTreeHead({ digests, logId: 'my-log', signer }).document;
 * const { proof } = consistencyProof({ digests, oldSize: 1 });
 * console.log(checkConsistency({ oldHead, newHead, proof, logPublicKey: keys.publicKeyMultikey }).ok); // true
 * ```
 */
export function checkConsistency(params: Params): Answer {
  return accountability('checkConsistency', params);
}

/**
 * Takes {"signer", "claim", "settlement", ...}: say what you expect, before the action.
 *
 * @example
 * ```ts
 * import { generateIdentity, commitOutcome } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const commit = commitOutcome({ signer, claim: { price: 10 }, settlement: { method: 'oracle', resolutionCriteria: 'close' } });
 * ```
 */
export function commitOutcome(params: Params): Answer {
  return accountability('commitOutcome', params);
}

/**
 * Takes {"commitment", "publicKey"}.
 *
 * @example
 * ```ts
 * import { generateIdentity, commitOutcome, verifyCommitment } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const commit = commitOutcome({ signer, claim: { price: 10 }, settlement: { method: 'oracle', resolutionCriteria: 'close' } });
 * console.log(verifyCommitment({ commitment: commit.document, publicKey: keys.publicKeyMultikey }).ok); // true
 * ```
 */
export function verifyCommitment(params: Params): Answer {
  return accountability('verifyCommitment', params);
}

/**
 * Takes {"signer", "commitment", "outcome", ...}: sign what came of it.
 *
 * @example
 * ```ts
 * import { generateIdentity, commitOutcome, attestOutcome } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const commit = commitOutcome({ signer, claim: { price: 10 }, settlement: { method: 'oracle', resolutionCriteria: 'close' } });
 * const attestation = attestOutcome({ signer, commitment: commit.document, outcome: { price: 11 }, secret: commit.secret });
 * ```
 */
export function attestOutcome(params: Params): Answer {
  return accountability('attestOutcome', params);
}

/**
 * Takes {"attestation", "publicKey", "commitment"?, "committerPublicKey"?}.
 *
 * @example
 * ```ts
 * import { generateIdentity, commitOutcome, attestOutcome, verifyAttestation } from '@vouch-protocol-official/sdk';
 * const keys = await generateIdentity('agent.example');
 * const seed = Buffer.from(JSON.parse(keys.privateKeyJwk).d, 'base64url').toString('base64');
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed };
 * const commit = commitOutcome({ signer, claim: { price: 10 }, settlement: { method: 'oracle', resolutionCriteria: 'close' } });
 * const { document: attestation } = attestOutcome({ signer, commitment: commit.document, outcome: { price: 11 }, secret: commit.secret });
 * console.log(verifyAttestation({ attestation, publicKey: keys.publicKeyMultikey }).ok); // true
 * ```
 */
export function verifyAttestation(params: Params): Answer {
  return accountability('verifyAttestation', params);
}

/**
 * Takes {"method", "reference", ...}: a proof that a commitment existed by a time.
 *
 * @example
 * ```ts
 * import { timestampAnchor } from '@vouch-protocol-official/sdk';
 * const { anchor } = timestampAnchor({ method: 'rfc3161', reference: 'receipt-123' });
 * console.log(anchor);
 * ```
 */
export function timestampAnchor(params: Params): Answer {
  return accountability('timestampAnchor', params);
}

/**
 * Takes {"ledger", ...}: where the records of an agent are kept.
 *
 * @example
 * ```ts
 * import { accountabilityPointer } from '@vouch-protocol-official/sdk';
 * const { pointer } = accountabilityPointer({ ledger: 'https://ledger.example' });
 * console.log(pointer);
 * ```
 */
export function accountabilityPointer(params: Params): Answer {
  return accountability('accountabilityPointer', params);
}

/**
 * Takes {"did", "records"}: the history as a plain text table.
 *
 * @example
 * ```ts
 * import { renderTable } from '@vouch-protocol-official/sdk';
 * console.log(renderTable({ did: 'did:web:agent.example', records: [] }).table);
 * ```
 */
export function renderTable(params: Params): Answer {
  return accountability('historyTable', params);
}

// -- an agent's history, read from files --------------------------------------

/** The most bytes read from any one source file. */
const MAX_SOURCE_BYTES = 64 * 1024 * 1024;

function errorName(error: unknown): string {
  const code = (error as { code?: string }).code;
  if (code === 'ENOENT') return 'FileNotFoundError';
  if (code === 'EACCES' || code === 'EPERM') return 'PermissionError';
  if (code === 'INVALID') return 'ValueError';
  return 'OSError';
}

/** A source file's bytes. Only a regular file: a pipe would never end. */
function readSource(file: string): string {
  const stat = fs.statSync(file);
  if (!stat.isFile() || stat.size > MAX_SOURCE_BYTES) {
    throw Object.assign(new Error('not a source file'), { code: 'INVALID' });
  }
  return fs.readFileSync(file).toString('utf8');
}

function source(kind: string, file: string): Params {
  try {
    return { kind, ref: file, text: readSource(file) };
  } catch (e) {
    return { kind, ref: file, unreadable: errorName(e) };
  }
}

function pathList(params: Params, name: string): string[] {
  const value = params[name] ?? [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
    throw new Error(`${name} must be a list of paths`);
  }
  return value as string[];
}

function isFile(file: string): boolean {
  try {
    return fs.statSync(file).isFile();
  } catch {
    return false;
  }
}

/** Files named, and the `.json` and `.jsonl` files inside folders named. */
function filesIn(named: string[]): string[] {
  const out: string[] = [];
  for (const given of named) {
    let names: string[];
    try {
      names = fs.readdirSync(given);
    } catch {
      out.push(given);
      continue;
    }
    out.push(
      ...names
        .filter((name) => name.endsWith('.json') || name.endsWith('.jsonl'))
        .map((name) => path.join(given, name))
        .filter(isFile)
        .sort(),
    );
  }
  return out;
}

const HISTORY_SOURCES = [
  'auditTrails', 'auditHeads', 'flightRecorders', 'transparency', 'grants', 'validatorDirs', 'vouchers',
];
const HISTORY_OPTIONS = ['did', 'keys', 'auditHeadKey', 'auditHeadSigners', 'logPublicKey', 'mldsa44Keys'];

/**
 * Everything an agent did, from the files you name: {did, auditTrails?,
 * auditHeads?, flightRecorders?, transparency?, grants?, validatorDirs?,
 * vouchers?, keys?, auditHeadKey?, auditHeadSigners?, logPublicKey?,
 * mldsa44Keys?} to {did, counts, records}. Each record says how far it was
 * checked. Node only.
 *
 * @example
 * ```ts
 * import * as fs from 'node:fs';
 * import * as os from 'node:os';
 * import * as path from 'node:path';
 * import { AuditTrail, buildHistory } from '@vouch-protocol-official/sdk';
 * const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-'));
 * const file = path.join(folder, 'audit.jsonl');
 * new AuditTrail(file).append({ action: 'read_file', actor: 'did:web:agent.example' });
 * const history = buildHistory({ did: 'did:web:agent.example', auditTrails: [file] });
 * console.log(history.counts);
 * ```
 */
export function buildHistory(params: Params): Answer {
  for (const name of Object.keys(params)) {
    if (!HISTORY_SOURCES.includes(name) && !HISTORY_OPTIONS.includes(name)) {
      throw new Error(`the request has an unknown member ${JSON.stringify(name)}`);
    }
  }
  const trails = pathList(params, 'auditTrails');
  const heads = (params.auditHeads ?? []) as unknown[];
  if (!Array.isArray(heads)) throw new Error('auditHeads must be a list');
  if (heads.length > trails.length) {
    throw new Error('each signed audit head goes with one audit trail: name the trails too');
  }
  const sources: Params[] = trails.map((file, n) => {
    const found = source('auditTrail', file);
    const head = heads[n];
    if (typeof head === 'string') {
      try {
        found.head = { text: readSource(head) };
      } catch (e) {
        found.head = { unreadable: errorName(e) };
      }
    } else if (head !== undefined && head !== null) {
      if (typeof head !== 'object' || Array.isArray(head)) throw new Error('a signed head is a path or an object');
      found.head = { text: asText(head) };
    }
    return found;
  });
  for (const file of pathList(params, 'flightRecorders')) sources.push(source('flightRecorder', file));
  for (const file of pathList(params, 'transparency')) sources.push(source('transparency', file));
  for (const file of filesIn(pathList(params, 'grants'))) sources.push(source('grant', file));
  for (const folder of pathList(params, 'validatorDirs')) {
    for (const [kind, name] of [['revocations', 'revocations.json'], ['lineage', 'lineage.jsonl']]) {
      const file = path.join(folder, name);
      // A validator that has written neither has no records.
      if (isFile(file)) sources.push(source(kind, file));
    }
  }
  for (const file of filesIn(pathList(params, 'vouchers'))) sources.push(source('voucher', file));
  const request: Params = { sources };
  for (const name of HISTORY_OPTIONS) if (name in params) request[name] = params[name];
  return accountability('history', request);
}

// -- the audit trail file ------------------------------------------------------

export interface AuditEntry {
  action: string;
  actor?: string;
  resource?: string;
  decision?: string;
  metadata?: Params;
  /** Now, when left out. */
  timestamp?: string;
}

const NO_FOLLOW = fs.constants.O_NOFOLLOW ?? 0;

/** The trail's text, or null when there is no file. A link is refused. */
function trailText(file: string): string | null {
  return trailRead(file)?.text ?? null;
}

/** The trail's text and how the file looked when it was read, or null when there is no file. A link is refused. */
function trailRead(file: string): { text: string; stat: fs.BigIntStats } | null {
  let fd: number;
  try {
    fd = fs.openSync(file, fs.constants.O_RDONLY | NO_FOLLOW | (fs.constants.O_NONBLOCK ?? 0));
  } catch (e) {
    if ((e as { code?: string }).code === 'ENOENT') return null;
    throw e;
  }
  try {
    const stat = fs.fstatSync(fd, { bigint: true });
    if (!stat.isFile()) throw new Error(`${file} is not a regular file`);
    if (stat.size > BigInt(MAX_SOURCE_BYTES)) throw new Error('the trail file is too large to read here');
    return { text: trailFileIo.readWhole(fd).toString('utf8'), stat };
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * The refusals of the core's trail writer for a file it would write: more
 * than one hard link, another owner, or write for the group or for others.
 */
function checkWritable(stat: fs.BigIntStats, file: string): void {
  if (!stat.isFile()) throw new Error(`the audit trail path ${file} is not a regular file`);
  if (stat.nlink !== 1n) throw new Error(`the audit trail file ${file} has more than one hard link; refusing it`);
  if (process.platform === 'win32') return;
  const uid = typeof process.geteuid === 'function' ? process.geteuid() : undefined;
  if (uid !== undefined && stat.uid !== BigInt(uid)) {
    throw new Error(`the audit trail file ${file} is owned by another user; refusing it`);
  }
  if ((stat.mode & 0o022n) !== 0n) {
    throw new Error(
      `the audit trail file ${file} can be written by other users; refusing it. ` +
        'Take away write for the group and for others (chmod go-w) and try again',
    );
  }
}

/**
 * How a trail file looked right after this writer's own last write: which
 * file it is, its size and times, and the last line it wrote. While the file
 * still looks the same, the next append need not read it all again.
 */
interface Seen {
  dev: bigint;
  ino: bigint;
  size: bigint;
  mtimeNs: bigint;
  ctimeNs: bigint;
  /** The last line of the file, with its newline. */
  last: Buffer;
}

function seenOf(stat: fs.BigIntStats, last: Buffer): Seen {
  return { dev: stat.dev, ino: stat.ino, size: stat.size, mtimeNs: stat.mtimeNs, ctimeNs: stat.ctimeNs, last };
}

/** The last line of whole lines of text, with its newline; empty for no text. */
function lastLine(bytes: Buffer): Buffer {
  if (bytes.length === 0) return bytes;
  const start = bytes.lastIndexOf(0x0a, bytes.length - 2) + 1;
  return Buffer.from(bytes.subarray(start));
}

/**
 * Whether the trail is as this writer left it, judged without reading it all:
 * the same file, size and times, and its last line still the one this writer
 * wrote or read. A rewrite that keeps a valid chain changes the last line,
 * because each entry's hash feeds the next.
 */
function asLeft(fd: number, now: fs.BigIntStats, seen: Seen | undefined, state: Answer): boolean {
  if (seen === undefined) return false;
  if (
    now.dev !== seen.dev ||
    now.ino !== seen.ino ||
    now.size !== seen.size ||
    now.mtimeNs !== seen.mtimeNs ||
    now.ctimeNs !== seen.ctimeNs
  ) {
    return false;
  }
  if (seen.size === 0n) return state.count === 0;
  const size = Number(seen.size);
  if (seen.last.length === 0 || seen.last.length > size) return false;
  const last = Buffer.alloc(seen.last.length);
  if (fs.readSync(fd, last, 0, last.length, size - last.length) !== last.length) return false;
  return last.equals(seen.last) && isLastEntry(last, state);
}

/** Whether a line is the entry that brought the chain to `state`: its seq and entry_hash. */
function isLastEntry(line: Buffer, state: Answer): boolean {
  try {
    const entry = JSON.parse(line.toString('utf8')) as { seq?: unknown; entry_hash?: unknown };
    return typeof state.count === 'number' && state.count > 0 && entry.seq === state.count - 1 && entry.entry_hash === state.head;
  } catch {
    return false;
  }
}

function headMembers(signedHead?: string, publicKey?: string): Params {
  return { ...(signedHead ? { signedHead } : {}), ...(publicKey ? { publicKey } : {}) };
}

/**
 * A file where each line is chained to the one before, so a changed or missing
 * line shows. Node only.
 *
 * One writer at a time: each append holds `<trail>.lock`, a file made only when
 * nobody else holds it and removed when the append ends. Python and every
 * other SDK take the same file, so writers in any language take turns. A
 * write by somebody else between two appends is read and checked, and
 * refused if it does not keep this chain.
 *
 * @example
 * ```ts
 * import * as fs from 'node:fs';
 * import * as os from 'node:os';
 * import * as path from 'node:path';
 * import { AuditTrail } from '@vouch-protocol-official/sdk';
 * const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-'));
 * const trail = new AuditTrail(path.join(folder, 'audit.jsonl'));
 * trail.append({ action: 'read_file', actor: 'did:web:agent.example' });
 * console.log(trail.verify().ok); // true
 * ```
 */
export class AuditTrail {
  readonly path: string;
  /** How many entries the signed head given at open covers. */
  readonly provenCount: number;
  private current: Answer;
  /** How the file looked after this writer last read or wrote it, or undefined to read it all again. */
  private seen: Seen | undefined;
  /** How long an append waits for another writer to finish. */
  lockWaitMs: number = LOCK_WAIT_MS;

  /**
   * Opens a trail (a missing file is a new one) and checks every line. With a
   * signed head and its signer's key, the file must hold what the head covers.
   */
  constructor(file: string, signedHead?: string, publicKey?: string) {
    this.path = path.resolve(file);
    const read = trailRead(this.path);
    const text = read?.text ?? '';
    const got = accountability('trailRead', { text, ...headMembers(signedHead, publicKey) });
    if (got.ok !== true) throw new Error(`the audit trail does not verify: ${got.reasons.join(', ')}`);
    this.current = got.state;
    this.provenCount = got.provenCount ?? 0;
    // The file as it was read: whole lines, and every byte of it.
    const bytes = Buffer.from(text, 'utf8');
    if (read && read.stat.size === BigInt(bytes.length) && (text === '' || text.endsWith('\n'))) {
      this.seen = seenOf(read.stat, lastLine(bytes));
    }
  }

  /** Where the chain stands: {count, head}. */
  state(): Answer {
    return { ...this.current };
  }

  /** Writes one entry. A refused entry writes nothing. */
  append(entry: AuditEntry): Answer {
    const record: Params = { timestamp: new Date().toISOString().replace(/\.\d+Z$/, 'Z') };
    for (const [name, value] of Object.entries(entry)) if (value !== undefined) record[name] = value;
    const release = takeTrailLock(this.path, this.lockWaitMs);
    try {
      return this.appendLocked(record);
    } finally {
      release();
    }
  }

  private appendLocked(record: Params): Answer {
    const fd = fs.openSync(
      this.path,
      fs.constants.O_RDWR | fs.constants.O_APPEND | fs.constants.O_CREAT | NO_FOLLOW,
      0o600,
    );
    const seen = this.seen;
    // Set again only once this append is written whole.
    this.seen = undefined;
    try {
      const before = fs.fstatSync(fd, { bigint: true });
      if (!before.isFile() || before.nlink !== 1n) throw new Error(`${this.path} is not a plain file of its own`);
      checkWritable(before, this.path);
      let state = this.current;
      if (!asLeft(fd, before, seen, this.current)) {
        // Somebody else may have written since: read it all, and check it
        // still holds this writer's chain.
        const text = trailText(this.path) ?? '';
        if (text !== '' && !text.endsWith('\n')) {
          throw new Error('the trail ends in a half written line, so nothing was written');
        }
        const held = accountability('trailRead', { text, mustHold: [this.current] });
        if (held.ok !== true) throw new Error(`the audit trail does not verify: ${held.reasons.join(', ')}`);
        state = held.state;
      }
      const got = ruleCall<Answer>('accountabilityRules', { fn: 'trailAppend', state, entry: record });
      const line = Buffer.from(`${got.line}\n`, 'utf8');
      if (fs.writeSync(fd, line) !== line.length) throw new Error('the line was not written whole');
      fs.fsyncSync(fd);
      const after = fs.fstatSync(fd, { bigint: true });
      if (after.size !== before.size + BigInt(line.length)) {
        throw new Error('another program wrote to the trail at the same moment');
      }
      this.current = got.state;
      this.seen = seenOf(after, line);
      return got;
    } finally {
      fs.closeSync(fd);
    }
  }

  /** Reads the file and checks every line now, and that it still holds this chain. */
  verify(signedHead?: string, publicKey?: string): Answer {
    return AuditTrail.read(this.path, signedHead, publicKey);
  }

  /** Signs where the chain stands: keep it apart from the trail, so a cut shows. */
  signedHead(signer: Params): Answer {
    return accountability('signedHead', { state: this.current, signer });
  }

  /** The whole trail as one signed document. */
  signedExport(signer: Params): Answer {
    return accountability('signedExport', { text: trailText(this.path) ?? '', signer });
  }

  /** Checks a trail you did not write. */
  static read(file: string, signedHead?: string, publicKey?: string): Answer {
    const text = trailText(file);
    if (text === null) throw new Error(`there is no trail file at ${file}`);
    return { ...accountability('trailRead', { text, ...headMembers(signedHead, publicKey) }), text };
  }
}
