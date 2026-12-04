/**
 * Heartbeat session lineage: the equivocation proof (Specification §11.10).
 *
 * Mirrors `vouch/lineage.py` (the reference) and the Rust core's `lineage`
 * module. An opening (the first heartbeat of a session) names the session it
 * follows in its signed body: `"predecessor": {"session": "<id>"}` or
 * `"genesis"`. Two openings with the same subject, signed by the same key,
 * that name the same predecessor but carry different session ids prove the
 * key is held twice. Two heartbeats of one session never are one (a resend, a
 * re-dated resend, a resend without its audience, or the next interval).
 * Shared vector: test-vectors/heartbeat-equivocation/. The validator's lineage
 * registry and the agent's lineage store live in the reference only.
 */

import * as crypto from 'crypto';

import { isStrictEd25519PublicKeyObject, verifyProof } from './data-integrity';
import { decode as decodeMultikey } from './multikey';
import { tryParseProtocolTimeNs } from './timefmt';

export const GENESIS = 'genesis';
export const EQUIVOCATION_TYPE = 'VouchHeartbeatEquivocation';
export const EQUIVOCATION_PROVEN = 'equivocation_proven';
export const HEARTBEAT_PROTOCOL_VERSION = '1.0';
export const HEARTBEAT_REQUEST_TYPE = 'heartbeat_request';
/** The fields that ride beside a heartbeat's signed body. */
export const SIDECAR_FIELDS: readonly string[] = ['authorityState', 'lineage'];
export const MAX_DID_LENGTH = 1024;
export const MAX_SESSION_ID_LENGTH = 256;
export const MAX_AUDIENCE = 16;
export const MAX_EARLIER_REVEALS = 16;
const MAX_MERKLE_ROOT_LENGTH = 128;
/** How many proofs `proofAppliesTo` looks at. */
export const MAX_PROOFS_CHECKED = 16;

type Obj = Record<string, unknown>;

function asObj(v: unknown): Obj | null {
  return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : null;
}

function has(o: Obj, k: string): boolean {
  return Object.prototype.hasOwnProperty.call(o, k);
}

/** Length in code points, as the reference counts it. */
function cpLength(s: string): number {
  let n = 0;
  for (const _ of s) n++; // eslint-disable-line @typescript-eslint/no-unused-vars
  return n;
}

function isSafeUint(v: unknown): boolean {
  return typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= Number.MAX_SAFE_INTEGER;
}

/** Why a `predecessor` value is not well formed, or null. */
export function predecessorProblem(value: unknown): string | null {
  if (value === GENESIS) return null;
  const o = asObj(value);
  if (!o || Object.keys(o).length !== 1 || !has(o, 'session')) {
    return 'predecessor must be "genesis" or {"session": "<session id>"}';
  }
  const s = o.session;
  if (typeof s !== 'string' || s === '' || cpLength(s) > MAX_SESSION_ID_LENGTH) {
    return `predecessor.session must be a session id of 1 to ${MAX_SESSION_ID_LENGTH} characters`;
  }
  return null;
}

/** A stable text for a well-formed predecessor. */
export function predecessorKey(value: unknown): string {
  if (value === GENESIS) return GENESIS;
  return 'session:' + String((asObj(value) ?? {}).session ?? '');
}

/** The heartbeat without the fields that ride outside its signed body. */
export function stripSidecars(heartbeat: Obj): Obj {
  const out: Obj = {};
  for (const [k, v] of Object.entries(heartbeat)) {
    if (!SIDECAR_FIELDS.includes(k)) out[k] = v;
  }
  return out;
}

const ID_CHAR = '(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})';
const DID_SYNTAX = new RegExp(`^did:[a-z0-9]+:(?:${ID_CHAR}*:)*${ID_CHAR}+$`);
const CANARY_VALUE = /^u[A-Za-z0-9_-]{43}$/;
const AUTHORITY_DIGEST = /^uEi[A-Za-z0-9_-]{44}$/;

/**
 * DID syntax: "did:", a lowercase method name, ":", and a method-specific id
 * of letters, digits, ".", "-", "_", "%XX" and ":" (not ending in ":").
 */
export function isDidSyntax(s: string): boolean {
  return DID_SYNTAX.test(s);
}

/** A canary commitment or reveal: "u" and 43 base64url characters in their one canonical spelling. */
export function isCanaryValue(v: unknown): boolean {
  if (typeof v !== 'string' || !CANARY_VALUE.test(v)) return false;
  const raw = Buffer.from(v.slice(1), 'base64url');
  return raw.length === 32 && raw.toString('base64url') === v.slice(1);
}

function audienceOk(v: unknown): boolean {
  const items = typeof v === 'string' ? [v] : v;
  if (!Array.isArray(items) || items.length < 1 || items.length > MAX_AUDIENCE) return false;
  return items.every((i) => typeof i === 'string' && i !== '' && cpLength(i) <= MAX_DID_LENGTH);
}

/**
 * Why a heartbeat request (its signed body, sidecars left out) is not well
 * formed, or null: the reference's wire-format rules (§11.3), in its order.
 */
export function heartbeatRequestProblem(value: unknown): string | null {
  const d = asObj(value);
  if (!d) return 'heartbeat request must be a dict';
  if (d.version !== HEARTBEAT_PROTOCOL_VERSION) return `version must be '${HEARTBEAT_PROTOCOL_VERSION}'`;
  if (d.type !== HEARTBEAT_REQUEST_TYPE) return `type must be '${HEARTBEAT_REQUEST_TYPE}'`;
  for (const required of [
    'subject_did',
    'session_id',
    'interval_index',
    'issued_at',
    'actionMerkleRoot',
    'canaryCommitment',
    'behavioralDigest',
  ]) {
    if (!has(d, required)) return `${required} is required`;
  }
  for (const [name, limit] of [
    ['subject_did', MAX_DID_LENGTH],
    ['session_id', MAX_SESSION_ID_LENGTH],
  ] as const) {
    const s = d[name];
    if (typeof s !== 'string' || s === '') return `${name} must be a non-empty string`;
    if (cpLength(s) > limit) return `${name} is longer than ${limit} characters`;
  }
  if (!isDidSyntax(d.subject_did as string)) return 'subject_did must be a DID';
  if (!isSafeUint(d.interval_index)) return 'interval_index must be a whole number from 0 to 2^53 - 1';
  if (has(d, 'authorityEpoch') && !isSafeUint(d.authorityEpoch)) {
    return 'authorityEpoch must be a whole number from 0 to 2^53 - 1';
  }
  if (typeof d.actionMerkleRoot !== 'string' || cpLength(d.actionMerkleRoot) > MAX_MERKLE_ROOT_LENGTH) {
    return 'actionMerkleRoot must be a multibase string';
  }
  if (!isCanaryValue(d.canaryCommitment)) return 'canaryCommitment must be a canary value';
  if (has(d, 'canaryReveal') && !isCanaryValue(d.canaryReveal)) return 'canaryReveal must be a canary value';
  if (has(d, 'canaryEarlierReveals')) {
    const earlier = d.canaryEarlierReveals;
    if (!Array.isArray(earlier) || earlier.length < 1 || earlier.length > MAX_EARLIER_REVEALS) {
      return `canaryEarlierReveals must be a list of 1 to ${MAX_EARLIER_REVEALS} canary values`;
    }
    if (!earlier.every(isCanaryValue)) return 'canaryEarlierReveals item must be a canary value';
  }
  const digest = asObj(d.behavioralDigest);
  if (!digest) return 'behavioralDigest must be an object';
  for (const counter of ['apiCalls', 'tokensConsumed']) {
    if (has(digest, counter) && !isSafeUint(digest[counter])) {
      return `behavioralDigest.${counter} must be a whole number from 0 to 2^53 - 1`;
    }
  }
  if (typeof digest.intentDriftScore === 'boolean') return 'behavioralDigest.intentDriftScore must be a number';
  if (has(d, 'audience') && !audienceOk(d.audience)) {
    return `audience must be a validator DID or a list of 1 to ${MAX_AUDIENCE} of them`;
  }
  if (has(d, 'actionLeafHashes')) {
    const h = d.actionLeafHashes;
    if (!Array.isArray(h) || !h.every((x) => typeof x === 'string')) {
      return 'actionLeafHashes must be a list of multibase strings';
    }
  }
  if (has(d, 'proof') && !asObj(d.proof)) return 'proof must be an object';
  if (has(d, 'authorityStateDigest')) {
    const v = d.authorityStateDigest;
    if (typeof v !== 'string' || !AUTHORITY_DIGEST.test(v)) {
      return 'authorityStateDigest must be a multibase SHA-256 digest';
    }
  }
  if (has(d, 'predecessor')) {
    const problem = predecessorProblem(d.predecessor);
    if (problem !== null) return problem;
  }
  if (tryParseProtocolTimeNs(d.issued_at) === null) return 'issued_at must be an ISO-8601 UTC timestamp';
  return null;
}

/** An agent key: a KeyObject, raw 32 bytes, a did:key DID, a Multikey, or raw bytes in base64. */
export type EquivocationKey = crypto.KeyObject | Uint8Array | string;

function agentKey(key: EquivocationKey): crypto.KeyObject | null {
  try {
    let raw: Uint8Array;
    if (key instanceof crypto.KeyObject) return isStrictEd25519PublicKeyObject(key) ? key : null;
    if (key instanceof Uint8Array) raw = key;
    else if (key.startsWith('did:key:') || key.startsWith('z')) {
      const { algorithm, rawKey } = decodeMultikey(key.startsWith('did:key:') ? key.slice(8) : key);
      if (algorithm !== 'Ed25519') return null;
      raw = rawKey;
    } else {
      if (!/^[A-Za-z0-9+/]*={0,2}$/.test(key)) return null;
      raw = Buffer.from(key, 'base64');
    }
    if (raw.length !== 32) return null;
    const k = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(raw).toString('base64url') } as crypto.JsonWebKey,
      format: 'jwk',
    });
    return isStrictEd25519PublicKeyObject(k) ? k : null;
  } catch {
    return null;
  }
}

/** The verdict of `verifyEquivocationProof`. */
export interface EquivocationVerdict {
  valid: boolean;
  reason: string;
}

/**
 * Check an equivocation proof against the agent's public key.
 *
 * It holds when both heartbeats are well-formed heartbeats of `agent`, both
 * are signed by `publicKey` for assertionMethod (a verification method of the
 * agent's DID), both are openings naming the same predecessor, and their
 * session ids differ. Two heartbeats of one session never prove anything.
 *
 * Reasons, in the reference's order: `proof_malformed:type`,
 * `proof_malformed:agent`, `proof_malformed:two heartbeats are needed`,
 * `proof_key_unusable`, then per heartbeat `proof_malformed:heartbeat`,
 * `proof_subject_mismatch`, `proof_signature_invalid`,
 * `proof_not_an_opening`, then `proof_predecessors_differ`,
 * `proof_same_session`, `proof_genesis_openings` (two openings that both
 * name "genesis" are what an honest agent sends when it starts again without
 * its lineage file); `equivocation_proven` when it holds.
 */
export function verifyEquivocationProof(proof: unknown, publicKey: EquivocationKey): EquivocationVerdict {
  const no = (reason: string): EquivocationVerdict => ({ valid: false, reason });
  const p = asObj(proof);
  if (!p || p.type !== EQUIVOCATION_TYPE) return no('proof_malformed:type');
  const agent = p.agent;
  if (typeof agent !== 'string' || agent === '') return no('proof_malformed:agent');
  const beats = p.heartbeats;
  if (!Array.isArray(beats) || beats.length !== 2) return no('proof_malformed:two heartbeats are needed');
  const key = agentKey(publicKey);
  if (!key) return no('proof_key_unusable');
  const openings: Array<[string, string]> = [];
  for (const b of beats) {
    const beat = asObj(b);
    if (!beat) return no('proof_malformed:heartbeat');
    const signed = stripSidecars(beat);
    if (heartbeatRequestProblem(signed) !== null) return no('proof_malformed:heartbeat');
    if (signed.subject_did !== agent) return no('proof_subject_mismatch');
    const sig = asObj(signed.proof);
    const method = sig?.verificationMethod;
    if (!sig || typeof method !== 'string' || method.split('#', 1)[0] !== agent || sig.proofPurpose !== 'assertionMethod') {
      return no('proof_signature_invalid');
    }
    try {
      if (!verifyProof(signed, key)) return no('proof_signature_invalid');
    } catch {
      return no('proof_signature_invalid');
    }
    if (!has(signed, 'predecessor')) return no('proof_not_an_opening');
    openings.push([predecessorKey(signed.predecessor), signed.session_id as string]);
  }
  if (openings[0][0] !== openings[1][0]) return no('proof_predecessors_differ');
  if (openings[0][1] === openings[1][1]) return no('proof_same_session');
  if (openings[0][0] === GENESIS) return no('proof_genesis_openings');
  return { valid: true, reason: EQUIVOCATION_PROVEN };
}

/**
 * The first of `proofs` that holds for `did` under `publicKey`, or null.
 * Proofs for other DIDs are skipped first; at most `MAX_PROOFS_CHECKED`
 * proofs that name `did` are checked, wherever they sit in the list. A
 * verifier that holds such a proof for a caller, or for a DID in its
 * delegation chain, refuses the call (`agent_equivocated`).
 */
export function proofAppliesTo(proofs: readonly unknown[], did: string, publicKey: EquivocationKey): unknown {
  let checked = 0;
  for (const proof of proofs) {
    const p = asObj(proof);
    if (!p || p.agent !== did) continue;
    if (checked >= MAX_PROOFS_CHECKED) break;
    checked += 1;
    if (verifyEquivocationProof(p, publicKey).valid) return proof;
  }
  return null;
}
