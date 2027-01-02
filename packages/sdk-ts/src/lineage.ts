/**
 * Heartbeat session lineage: the equivocation proof (Specification §11.10).
 *
 * Every rule runs in the Rust core's `lineage` module (through `./core`), the
 * same code as the reference and every other Vouch Protocol SDK. An opening (the first heartbeat of a session) names the session it
 * follows in its signed body: `"predecessor": {"session": "<id>"}` or
 * `"genesis"`. Two openings with the same subject, signed by the same key,
 * that name the same predecessor but carry different session ids prove the
 * key is held twice. Two heartbeats of one session never are one (a resend, a
 * re-dated resend, a resend without its audience, or the next interval).
 * Shared vector: test-vectors/heartbeat-equivocation/. The vitals service's lineage
 * registry and the agent's lineage store live in the reference only.
 */

import * as crypto from 'crypto';

import { core, toJsonText } from './core';
import { isStrictEd25519PublicKeyObject } from './data-integrity';
import { decode as decodeMultikey } from './multikey';
import { checkMembers, type RecordChecking } from './record-proofs';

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
/** How many proofs `proofAppliesTo` looks at. */
export const MAX_PROOFS_CHECKED = 16;


/** A value as JSON text for the core; "null" when it has no JSON form. */
function json(value: unknown): string {
  try {
    return toJsonText(value);
  } catch {
    return 'null';
  }
}

/** Why a `predecessor` value is not well formed, or null. */
export function predecessorProblem(value: unknown): string | null {
  return core().lineagePredecessorProblem(json(value)) ?? null;
}

/** The predecessor as a key: "genesis", or "session:<id>". */
export function predecessorKey(value: unknown): string {
  return core().lineagePredecessorKey(json(value));
}

/** True when `s` is a DID as heartbeats require one. */
export function isDidSyntax(s: string): boolean {
  return core().lineageIsDidSyntax(s);
}

/** True for a canary value: "u" and 43 base64url characters (32 bytes, unused bits zero). */
export function isCanaryValue(v: unknown): boolean {
  return core().lineageIsCanaryValue(json(v));
}

/** Why a value is not a well-formed heartbeat request body, or null. */
export function heartbeatRequestProblem(value: unknown): string | null {
  return core().heartbeatRequestProblem(json(value)) ?? null;
}

/** An agent key: a KeyObject, raw 32 bytes, a did:key DID, a Multikey, or raw bytes in base64. */
export type EquivocationKey = crypto.KeyObject | Uint8Array | string;

function agentKeyObject(key: EquivocationKey): crypto.KeyObject | null {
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

/** The agent key as the core reads it: raw bytes in base64, or "" when unusable. */
function agentKey(key: EquivocationKey): string {
  const k = agentKeyObject(key);
  if (!k) return '';
  const jwk = k.export({ format: 'jwk' }) as { x?: string };
  return jwk.x ? Buffer.from(jwk.x, 'base64url').toString('base64') : '';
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
 *
 * Each heartbeat needs both the agent's signatures: give its ML-DSA key as
 * `mldsaPublicKey`. With one signature the reason is `post_quantum_required`,
 * and with no ML-DSA key `mldsa_key_missing`. `requirePostQuantum: false`
 * checks the Ed25519 signatures alone, for heartbeats made with 5.0.0 or older.
 *
 * @throws Error `mldsaPublicKey` is no ML-DSA key.
 */
export function verifyEquivocationProof(
  proof: unknown,
  publicKey: EquivocationKey,
  options: RecordChecking = {},
): EquivocationVerdict {
  const { mldsaPublicKey, requirePostQuantum } = checkMembers(options) as {
    mldsaPublicKey?: string;
    requirePostQuantum: boolean;
  };
  return JSON.parse(
    core().verifyEquivocationProof(json(proof), agentKey(publicKey), mldsaPublicKey, requirePostQuantum),
  ) as EquivocationVerdict;
}

/**
 * The first of `proofs` that holds for `did` under `publicKey`, or null.
 * Proofs for other DIDs are skipped first; at most `MAX_PROOFS_CHECKED`
 * proofs that name `did` are checked, wherever they sit in the list. A
 * verifier that holds such a proof for a caller, or for a DID in its
 * delegation chain, refuses the call (`agent_equivocated`).
 */
export function proofAppliesTo(proofs: readonly unknown[], did: string, publicKey: EquivocationKey): unknown {
  const index = core().equivocationProofAppliesTo(json(proofs), did, agentKey(publicKey));
  return index >= 0 ? proofs[index] : null;
}
