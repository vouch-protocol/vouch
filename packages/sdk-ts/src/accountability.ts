// The audit trail, the public log, outcomes and an agent's history, over the
// Rust core. Each function takes one object and answers with one. A member
// that is a signed record ("commitment", "treeHead" ...) may be given as the
// object or as its JSON text. A signer is {did, verificationMethod, created,
// seed, mldsaSecretKey, mldsaPublicKey}, the seed in standard base64. A record
// carries two signatures, Ed25519 and ML-DSA: `postQuantum: false` in the
// signer signs with the first alone. A check takes both public keys
// (`publicKey` and `mldsaPublicKey`), and `requirePostQuantum: false` reads a
// record with one signature, made with 5.0.0 or older. A request that cannot
// be used, or a rule that refuses to sign, throws.

import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

import { ruleCall } from './core';
import { pinnedMldsaKeys } from './mldsa-pins';
import { requiresPostQuantum } from './pq-defaults';
import type { RecordChecking } from './record-proofs';
import { LOCK_WAIT_MS, type TrailTurn, readSettled, takeTrailTurn, trailFileIo } from './trail-lock';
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
 * const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-'));
 * const trail = new AuditTrail(path.join(folder, 'audit.jsonl'));
 * trail.append({ action: 'read_file' });
 * const { document } = trail.signedExport(signer);
 * console.log(verifyExport({ document, publicKey: keys.publicKeyMultikey, mldsaPublicKey: mldsa.publicKey }).ok); // true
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
 * const { document } = buildOversight({ signer, reviewer: 'did:web:reviewer.example', actionRef: 'urn:uuid:1', decision: 'approved' });
 * console.log(verifyOversight({ document, publicKey: keys.publicKeyMultikey, mldsaPublicKey: mldsa.publicKey }).ok); // true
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
 * const digests = ['first', 'second'].map((entryText) => entryDigest({ entryText }).digest);
 * const { document: treeHead } = signTreeHead({ digests, logId: 'my-log', signer });
 * console.log(verifyTreeHead({ treeHead, logPublicKey: keys.publicKeyMultikey, logMldsaPublicKey: mldsa.publicKey }).ok); // true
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
 * const digests = ['first', 'second'].map((entryText) => entryDigest({ entryText }).digest);
 * const { document: treeHead } = signTreeHead({ digests, logId: 'my-log', signer });
 * const { proof } = inclusionProof({ digests, index: 0 });
 * console.log(checkInclusion({ entryText: 'first', index: 0, treeHead, proof, logPublicKey: keys.publicKeyMultikey, logMldsaPublicKey: mldsa.publicKey }).ok); // true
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
 * const digests = ['first', 'second'].map((entryText) => entryDigest({ entryText }).digest);
 * const oldHead = signTreeHead({ digests: digests.slice(0, 1), logId: 'my-log', signer }).document;
 * const newHead = signTreeHead({ digests, logId: 'my-log', signer }).document;
 * const { proof } = consistencyProof({ digests, oldSize: 1 });
 * console.log(checkConsistency({ oldHead, newHead, proof, logPublicKey: keys.publicKeyMultikey, logMldsaPublicKey: mldsa.publicKey }).ok); // true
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
 * const commit = commitOutcome({ signer, claim: { price: 10 }, settlement: { method: 'oracle', resolutionCriteria: 'close' } });
 * console.log(verifyCommitment({ commitment: commit.document, publicKey: keys.publicKeyMultikey, mldsaPublicKey: mldsa.publicKey }).ok); // true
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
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
 * const [mldsa] = keys.additionalKeys; // the ML-DSA key, for the second signature
 * const signer = { did: 'did:web:agent.example', verificationMethod: 'did:web:agent.example#key-1', created: '2026-01-01T00:00:00Z', seed, mldsaSecretKey: mldsa.privateKey, mldsaPublicKey: mldsa.publicKey };
 * const commit = commitOutcome({ signer, claim: { price: 10 }, settlement: { method: 'oracle', resolutionCriteria: 'close' } });
 * const { document: attestation } = attestOutcome({ signer, commitment: commit.document, outcome: { price: 11 }, secret: commit.secret });
 * console.log(verifyAttestation({ attestation, publicKey: keys.publicKeyMultikey, mldsaPublicKey: mldsa.publicKey }).ok); // true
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
  'auditTrails', 'auditHeads', 'flightRecorders', 'transparency', 'grants', 'vitalsDirs', 'livePasses',
];
const HISTORY_OPTIONS = ['did', 'keys', 'auditHeadKey', 'auditHeadSigners', 'logPublicKey', 'mldsaKeys', 'requirePostQuantum'];

/**
 * Everything an agent did, from the files you name: {did, auditTrails?,
 * auditHeads?, flightRecorders?, transparency?, grants?, vitalsDirs?,
 * livePasses?, keys?, auditHeadKey?, auditHeadSigners?, logPublicKey?,
 * mldsaKeys?} to {did, counts, records}. Each record says how far it was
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
  for (const folder of pathList(params, 'vitalsDirs')) {
    for (const [kind, name] of [['revocations', 'revocations.json'], ['lineage', 'lineage.jsonl']]) {
      const file = path.join(folder, name);
      // A vitals service that has written neither has no records.
      if (isFile(file)) sources.push(source(kind, file));
    }
  }
  for (const file of filesIn(pathList(params, 'livePasses'))) sources.push(source('livePass', file));
  const request: Params = { sources };
  for (const name of HISTORY_OPTIONS) if (name in params) request[name] = params[name];
  if (request.mldsaKeys) request.mldsaKeys = pinnedMldsaKeys(request.mldsaKeys);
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

/** The trail's whole text, or null when there is no file. A link is refused. */
function trailText(file: string): string | null {
  return readSettled(file, (settled) => {
    const fd = openTrailFile(file);
    if (fd === null) return null;
    try {
      const stat = fs.fstatSync(fd, { bigint: true });
      if (!stat.isFile()) throw new Error(`${file} is not a regular file`);
      if (stat.size > BigInt(MAX_SOURCE_BYTES)) throw new Error('the trail file is too large to read here');
      const text = trailFileIo.readWhole(fd).toString('utf8');
      settled(fd);
      return text;
    } finally {
      fs.closeSync(fd);
    }
  });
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
 * How a trail file looked right after this writer last read or wrote it:
 * which file it is, its size, and its last line. While the file is the same
 * one, no shorter, and still has that line where it was, the next append
 * reads only what other writers added after it.
 */
interface Seen {
  dev: bigint;
  ino: bigint;
  size: bigint;
  /** When the file was last changed, to tell a file written over from one left alone. */
  mtimeNs: bigint;
  ctimeNs: bigint;
  /** The last line of the file, with its newline. */
  last: Buffer;
  /** The hash of the last TAIL_BYTES of the file: an edit there within one clock tick changes it. */
  tail: string;
}

/** The line that a turn which was lost had written, and where. */
interface Wrote {
  at: number;
  line: Buffer;
  got: Answer;
}

/** How much of the end of the trail each append compares byte for byte, as the core does. */
const TAIL_BYTES = 16 * 1024;

/** The SHA-256 of the last TAIL_BYTES of the first `size` bytes of the file (all of them when there are fewer). */
function tailOf(fd: number, size: number): string {
  const length = Math.min(size, TAIL_BYTES);
  const bytes = Buffer.alloc(length);
  if (length > 0 && trailFileIo.readAt(fd, bytes, size - length) !== length) return '';
  return createHash('sha256').update(bytes).digest('hex');
}

/** The last line of whole lines of text, with its newline; empty for no text. */
function lastLine(bytes: Buffer): Buffer {
  if (bytes.length === 0) return bytes;
  const start = bytes.length < 2 ? 0 : bytes.lastIndexOf(0x0a, bytes.length - 2) + 1;
  return Buffer.from(bytes.subarray(start));
}

/** The last line of whole lines of text that is not empty, or undefined. */
function lastEntry(bytes: Buffer): Buffer | undefined {
  let end = bytes.length;
  while (end > 0 && bytes[end - 1] === 0x0a) end--;
  return end === 0 ? undefined : Buffer.from(bytes.subarray(bytes.lastIndexOf(0x0a, end - 1) + 1, end));
}

/** The byte at `at`, or -1 when it cannot be read. */
function byteAt(fd: number, at: number): number {
  const one = Buffer.alloc(1);
  return fs.readSync(fd, one, 0, 1, at) === 1 ? one[0] : -1;
}

/**
 * Where to read on from when the trail is as this writer left it, give or
 * take what other writers added after it; undefined to read it all. It is
 * when the file is the same one, longer or untouched, and this writer's last line
 * is still at its old place, byte for byte, as the entry that brought the
 * chain to `state`. A rewrite that keeps a valid chain changes that line,
 * because each entry's hash feeds the next.
 */
function readOnFrom(fd: number, now: fs.BigIntStats, seen: Seen | undefined, state: Answer): number | undefined {
  if (seen === undefined) return undefined;
  if (now.dev !== seen.dev || now.ino !== seen.ino || now.size < seen.size) return undefined;
  // Another writer only ever adds: the same size after a change means the
  // file was written over, so it is all read again.
  if (now.size === seen.size && (now.mtimeNs !== seen.mtimeNs || now.ctimeNs !== seen.ctimeNs)) return undefined;
  if (seen.size === 0n) return state.count === 0 ? 0 : undefined;
  const size = Number(seen.size);
  const length = seen.last.length;
  if (length === 0 || length > size || seen.last[length - 1] !== 0x0a) return undefined;
  if (byteAt(fd, size - 1) !== 0x0a) return undefined;
  const last = Buffer.alloc(length);
  if (trailFileIo.readAt(fd, last, size - length) !== length) return undefined;
  if (tailOf(fd, size) !== seen.tail) return undefined;
  return last.equals(seen.last) && isLastEntry(last, state) ? size : undefined;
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

/** How much of a trail is read and checked at a time. */
const SCAN_BYTES = 8 * 1024 * 1024;
/** The longest line a trail may hold, as the core's own file reader allows. */
const MAX_LINE_BYTES = 64 * 1024 * 1024;

/** What a pass over a trail file found. */
interface Scanned {
  /** The core's check of every line read: {ok, reasons, state, provenCount, ...}. */
  answer: Answer;
  /** Where the read stopped: the file's size as read. */
  end: number;
  /** The last line, with its newline when it has one. */
  last: Buffer;
  /** The last line that is not empty: the last entry. */
  entry: Buffer;
}

/** The entry count a check is about (the signed head's or the state to hold), or -1 for the first part. */
function countChecked(checks: Params): number {
  const hold = checks.mustHold as Answer[] | undefined;
  if (Array.isArray(hold) && hold.length > 0) return hold[0].count;
  if (typeof checks.signedHead === 'string') {
    try {
      const count = (JSON.parse(checks.signedHead) as { count?: unknown }).count;
      if (typeof count === 'number' && Number.isSafeInteger(count) && count >= 0) return count;
    } catch {
      // The core says what is wrong with it.
    }
  }
  return -1;
}

/** The lines and the entries (lines that are not empty) of whole lines of bytes. */
function lineCounts(bytes: Buffer): { lines: number; entries: number } {
  let lines = 0;
  let entries = 0;
  let start = 0;
  for (;;) {
    const end = bytes.indexOf(0x0a, start);
    if (end < 0) break;
    lines += 1;
    if (end > start) entries += 1;
    start = end + 1;
  }
  return { lines, entries };
}

/** A refusal for a line, numbered from the file's first line. */
function numbered(answer: Answer, before: number): Answer {
  if (before === 0 || typeof answer.malformedLine !== 'number') return answer;
  const line = answer.malformedLine + before;
  const reasons = (answer.reasons as string[]).map((r) => (r.startsWith('line_malformed:') ? `line_malformed:${line}` : r));
  return { ...answer, reasons, malformedLine: line };
}

/**
 * Check a trail file from byte `from` to its end, a part at a time, so a
 * trail of any size is checked without holding it all: only where the chain
 * stands and the last line are kept. `after` is where the chain stands at
 * `from` (none from the start). `checks` (a signed head, states it must
 * hold) go with the part that holds the entry they are about.
 */
function scanTrail(fd: number, from: number, after: Answer | undefined, checks: Params): Scanned {
  trailFileIo.scanned(after === undefined);
  const at = countChecked(checks);
  let checksLeft = Object.keys(checks).length > 0;
  let state = after;
  let proven = 0;
  let signedBy: unknown = null;
  let pos = from;
  let carry: Buffer = Buffer.alloc(0);
  let before = 0;
  let last: Buffer = Buffer.alloc(0);
  let entry: Buffer = last;
  // No bigger than the file needs: an append mostly reads a line or none.
  const part = Buffer.allocUnsafe(Math.max(4096, Math.min(SCAN_BYTES, Number(fs.fstatSync(fd).size) - from)));
  // One part of whole lines (or the last line without its newline) to the core.
  const check = (text: string, entries: number, final: boolean): Answer | undefined => {
    const withChecks = checksLeft && (final || at < 0 || at <= (state?.count ?? 0) + entries);
    const got = accountability('trailRead', { text, ...(state ? { after: state } : {}), ...(withChecks ? checks : {}) });
    if (got.ok !== true) return numbered(got, before);
    if (withChecks) {
      checksLeft = false;
      proven = got.provenCount ?? 0;
      signedBy = got.signedBy ?? null;
    }
    state = got.state;
    return final ? { ...got, provenCount: proven, signedBy } : undefined;
  };
  const tooLong = (): Scanned => ({
    answer: {
      ok: false,
      reasons: [`line_malformed:${before + 1}`],
      brokenAt: null,
      malformedLine: before + 1,
      state: null,
      provenCount: 0,
      signedBy: null,
    },
    end: pos,
    last,
    entry,
  });
  for (;;) {
    const n = trailFileIo.readAt(fd, part, pos);
    if (n === 0) break;
    pos += n;
    const bytes = carry.length > 0 ? Buffer.concat([carry, part.subarray(0, n)]) : part.subarray(0, n);
    const end = bytes.lastIndexOf(0x0a);
    carry = Buffer.from(bytes.subarray(end + 1));
    if (carry.length > MAX_LINE_BYTES) return tooLong();
    if (end < 0) continue;
    const whole = bytes.subarray(0, end + 1);
    last = lastLine(whole);
    entry = lastEntry(whole) ?? entry;
    const counts = lineCounts(whole);
    const refused = check(whole.toString('utf8'), counts.entries, false);
    if (refused) return { answer: refused, end: pos, last, entry };
    before += counts.lines;
  }
  if (carry.length > 0) last = entry = carry;
  if (carry.length === 0 && !checksLeft && state !== undefined) {
    // Every line read was checked, and nothing is left to ask.
    return { answer: { ok: true, reasons: [], brokenAt: null, malformedLine: null, state, provenCount: proven, signedBy }, end: pos, last, entry };
  }
  const answer = check(carry.toString('utf8'), carry.length > 0 ? 1 : 0, true) as Answer;
  return { answer, end: pos, last, entry };
}

/** The trail open for reading, or null when there is no file. A link is refused. */
function openTrailFile(file: string): number | null {
  try {
    return fs.openSync(file, fs.constants.O_RDONLY | NO_FOLLOW | (fs.constants.O_NONBLOCK ?? 0));
  } catch (e) {
    if ((e as { code?: string }).code === 'ENOENT') return null;
    throw e;
  }
}

function headMembers(signedHead?: string, publicKey?: string, options: RecordChecking = {}): Params {
  const { mldsaPublicKey, requirePostQuantum } = options;
  return {
    ...(signedHead ? { signedHead, requirePostQuantum: requiresPostQuantum(requirePostQuantum) } : {}),
    ...(publicKey ? { publicKey } : {}),
    ...(mldsaPublicKey ? { mldsaPublicKey } : {}),
  };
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
 * When a trail is opened while another program is putting a copy in its place,
 * its last line is not certain yet: the copy may lack it. Until this writer's
 * first append, that one line may differ, and no other. Who can write to the
 * trail's folder could put a copy file there to cause this, so keep the folder
 * to its writers. A signed head is what proves the trail.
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
  /**
   * Where the chain stood before the last line, when a copy was still being put
   * in the trail's place at open. The copy may lack that line: a writer that
   * stood still wrote it late, and it was never counted as recorded. Until the
   * first append, the file must hold every line before that one.
   */
  private sure: Answer | undefined;
  /** How long an append waits for another writer to finish. */
  lockWaitMs: number = LOCK_WAIT_MS;

  /**
   * Opens a trail (a missing file is a new one) and checks every line. With a
   * signed head and its signer's keys (`publicKey` and
   * `options.mldsaPublicKey`), the file must hold what the head covers.
   * A trail of any size opens: it is read a part at a time.
   */
  constructor(file: string, signedHead?: string, publicKey?: string, options: RecordChecking = {}) {
    this.path = path.resolve(file);
    const checks = headMembers(signedHead, publicKey, options);
    const opened = readSettled(this.path, (settled) => {
      const fd = openTrailFile(this.path);
      if (fd === null) return null;
      try {
        const stat = fs.fstatSync(fd, { bigint: true });
        if (!stat.isFile()) throw new Error(`${this.path} is not a regular file`);
        const scanned = scanTrail(fd, 0, undefined, checks);
        const tail = scanned.answer.ok === true ? tailOf(fd, scanned.end) : '';
        return { stat, tail, settled: settled(fd), ...scanned };
      } finally {
        fs.closeSync(fd);
      }
    });
    if (opened === null) {
      const got = accountability('trailRead', { text: '', ...checks });
      if (got.ok !== true) throw new Error(`the audit trail does not verify: ${got.reasons.join(', ')}`);
      this.current = got.state;
      this.provenCount = got.provenCount ?? 0;
      return;
    }
    const { stat, tail, answer, end, last, entry } = opened;
    if (answer.ok !== true) throw new Error(`the audit trail does not verify: ${answer.reasons.join(', ')}`);
    this.current = answer.state;
    this.provenCount = answer.provenCount ?? 0;
    if (!opened.settled && this.current.count > this.provenCount) {
      this.sure = { count: this.current.count - 1, head: JSON.parse(entry.toString('utf8')).prev_hash };
    }
    // The file as it was read: whole lines, and every byte of it.
    if (end === 0 || last[last.length - 1] === 0x0a) {
      this.seen = { dev: stat.dev, ino: stat.ino, size: BigInt(end), mtimeNs: stat.mtimeNs, ctimeNs: stat.ctimeNs, last, tail };
    }
  }

  /** Where the chain stands: {count, head}. */
  state(): Answer {
    return { ...this.current };
  }

  /** Writes one entry, and syncs it to disk. A refused entry writes nothing. */
  append(entry: AuditEntry): Answer {
    return this.appendWith(entry, true);
  }

  /**
   * Writes one entry; `sync` says whether to wait until it is on disk. A
   * guard whose trail is not required leaves that to the system. Not part of
   * the public API.
   */
  private appendWith(entry: AuditEntry, sync: boolean): Answer {
    const record: Params = { timestamp: new Date().toISOString().replace(/\.\d+Z$/, 'Z') };
    for (const [name, value] of Object.entries(entry)) if (value !== undefined) record[name] = value;
    const until = Date.now() + this.lockWaitMs;
    const wrote: Wrote[] = [];
    for (;;) {
      const turn = takeTrailTurn(this.path, this.lockWaitMs);
      try {
        const got = turn && this.appendInTurn(record, sync, turn, wrote);
        if (got) return got;
      } finally {
        turn?.end();
      }
      if (Date.now() >= until) {
        throw new Error(
          `other programs keep taking over the audit trail ${this.path}. This entry is not counted as ` +
            'recorded. Open the trail again to see whether it is there',
        );
      }
    }
  }

  /**
   * One turn at an append, or undefined when another program took the turn
   * over. `wrote`: what the last turn that was lost had written, or nothing.
   */
  private appendInTurn(record: Params, sync: boolean, turn: TrailTurn, wrote: Wrote[]): Answer | undefined {
    const [current, seen] = [this.current, this.seen];
    try {
      const got = this.appendLocked(record, sync, turn, wrote);
      if (got) return got;
    } catch (error) {
      if (!turn.lost()) throw error;
    }
    [this.current, this.seen] = [current, seen];
    return undefined;
  }

  private appendLocked(record: Params, sync: boolean, turn: TrailTurn, wrote: Wrote[]): Answer | undefined {
    const fd = fs.openSync(
      this.path,
      fs.constants.O_RDWR | fs.constants.O_APPEND | fs.constants.O_CREAT | NO_FOLLOW,
      0o600,
    );
    const seen = this.seen;
    // Set again only once this append is written whole.
    this.seen = undefined;
    try {
      if (turn.lost()) return undefined;
      const before = fs.fstatSync(fd, { bigint: true });
      if (!before.isFile() || before.nlink !== 1n) throw new Error(`${this.path} is not a plain file of its own`);
      checkWritable(before, this.path);
      const size = Number(before.size);
      if (size > 0 && byteAt(fd, size - 1) !== 0x0a) {
        throw new Error('the trail ends in a half written line, so nothing was written');
      }
      // While the trail is as this writer left it, only what other writers
      // added since is read, and it must carry on this writer's chain.
      // Otherwise it is all read again, and must still hold this chain.
      const from = readOnFrom(fd, before, seen, this.current);
      const scanned =
        from === undefined
          ? scanTrail(fd, 0, undefined, { mustHold: [this.sure ?? this.current] })
          : scanTrail(fd, from, this.current, {});
      const held = scanned.answer;
      if (held.ok !== true) {
        throw new Error(
          `the audit trail does not verify: ${held.reasons.join(', ')}. Nothing was written. ` +
            'Look at the file, and open the trail again if it is the right one',
        );
      }
      if (scanned.end !== size) throw new Error('another program wrote to the trail at the same moment');
      for (const { at, line, got } of wrote) {
        // The trail is a copy of the file that line went to. Does it have it?
        const there = Buffer.alloc(line.length);
        if (trailFileIo.readAt(fd, there, at) === line.length && there.equals(line)) {
          this.sure = undefined;
          this.current = held.state;
          return got;
        }
      }
      const got = ruleCall<Answer>('accountabilityRules', { fn: 'trailAppend', state: held.state, entry: record });
      const line = Buffer.from(`${got.line}\n`, 'utf8');
      wrote.splice(0, 1, { at: size, line, got });
      if (fs.writeSync(fd, line) !== line.length) throw new Error('the line was not written whole');
      if (sync) trailFileIo.sync(fd);
      const after = fs.fstatSync(fd, { bigint: true });
      if (after.size !== before.size + BigInt(line.length)) {
        throw new Error('another program wrote to the trail at the same moment');
      }
      if (turn.lost()) return undefined;
      this.sure = undefined;
      this.current = got.state;
      this.seen = { dev: after.dev, ino: after.ino, size: after.size, mtimeNs: after.mtimeNs, ctimeNs: after.ctimeNs, last: line, tail: tailOf(fd, Number(after.size)) };
      return got;
    } finally {
      fs.closeSync(fd);
    }
  }

  /** Reads the file and checks every line now, and that it still holds this chain. */
  verify(signedHead?: string, publicKey?: string, options: RecordChecking = {}): Answer {
    return AuditTrail.read(this.path, signedHead, publicKey, options);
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
  static read(file: string, signedHead?: string, publicKey?: string, options: RecordChecking = {}): Answer {
    const text = trailText(file);
    if (text === null) throw new Error(`there is no trail file at ${file}`);
    return { ...accountability('trailRead', { text, ...headMembers(signedHead, publicKey, options) }), text };
  }
}
