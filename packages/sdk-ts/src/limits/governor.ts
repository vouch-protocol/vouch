/**
 * The task governor (new in 6.0.0), as `vouch.profiles.governor`
 * does it in Python. A governor decides what a worker agent may do for one
 * request and hands it grants that hold only that: these tools, these
 * arguments, this many calls. In the order the pieces are used:
 *
 * 1. {@link InputLevels} says which parts of a request may be acted on.
 * 2. {@link compileTask} turns the task policy into signed grants.
 * 3. The worker signs each call with {@link signGovernedCall}.
 * 4. The tool checks it with {@link TaskGrantGuard}.
 * 5. The governor records what it decided ({@link buildDecisionRecord}).
 *
 * {@link IssuingEpochs} ends a worker's tasks at once. The rules, and every
 * reason, are the Rust core's. An error is a refusal.
 */

import * as crypto from 'crypto';
import type { AuditEntry, AuditTrail } from '../accountability';
import { buildAuthorityState } from '../authority-state';
import type { AuthorityEpochs } from '../authority-epochs';
import { b64, core, ruleCall, unb64 } from '../core';
import { grantChain } from '../grant-chain';
import {
  Call,
  Decision,
  Guard,
  REASON_DID_NOT_VERIFY,
  REASON_MISMATCH,
  DETAIL_FAILED,
  DETAIL_STORE_UNAVAILABLE,
  recordRefusal,
} from '../guard/engine';
import type { EpochSource } from '../guard/epochs';
import { canonicalizeExact, exactJsonText } from '../jcs';
import { parseStrictJson } from '../policy/strict-json';
import { decode } from '../multikey';
import { policyFromObject, Policy } from '../policy';
import { checkMembers, signRecord, type RecordChecking, type RecordSigning } from '../record-proofs';
import { signsPostQuantum } from '../pq-defaults';
import { signingMembers } from '../robotics/post-quantum-rule';
import type { Signer } from '../signer';
import { BudgetPublicKey, publicKeyMember } from './budgets';
import {
  LimitAnswer,
  LimitRefusedError,
  LimitStore,
  MAX_SWAPS,
  allowedOrThrow,
  limitStoreOrDefault,
  limitsCall,
  protocolNow,
  readStored,
  stepAside,
  swapStored,
} from './store';

type Json = Record<string, unknown>;

/** A record given as a value or as its JSON text. */
function asText(value: unknown): string {
  return typeof value === 'string' ? value : exactJsonText(value);
}

/** The value of JSON text that names no member twice. */
function parsed(text: string): unknown {
  const { document, problems } = parseStrictJson(text);
  if (problems.length > 0) throw new Error('not valid JSON');
  return document;
}

interface Unsigned {
  prepared: unknown;
  signingInput: string;
}

/**
 * Sign what a rule left to sign, with both keys unless `postQuantum` is false.
 * The Ed25519 key stays in the signer; the ML-DSA key goes to the core, which
 * adds the ML-DSA proof beside the Ed25519 one.
 *
 * @throws Error two proofs are asked for, and the signer holds no ML-DSA key.
 */
async function attach(signer: Signer, unsigned: Unsigned, postQuantum?: boolean): Promise<Json> {
  const mldsa = signsPostQuantum(postQuantum) ? signingMembers(signer, true) : {};
  const input = unb64(unsigned.signingInput);
  const backend = signer['signFunc'];
  const signature = backend
    ? backend(input)
    : new Uint8Array(crypto.sign(null, input, await signer['rawPrivateKeyPromise']));
  const { rawKey } = decode(await signer.getPublicKeyMultikey());
  return ruleCall<{ credential: Json }>('identityRules', {
    fn: 'attach',
    prepared: unsigned.prepared,
    publicKey: b64(rawKey),
    signature: b64(signature),
    ...mldsa,
  }).credential;
}

// ---------------------------------------------------------------------------
// The owner's and a peer's side
// ---------------------------------------------------------------------------

/** What a request is about: text, an object, a list, or bytes. */
export type TaskContent = string | Uint8Array | Json | unknown[];

function contentMember(content: TaskContent): Json {
  return content instanceof Uint8Array ? { contentB64: b64(content) } : { content };
}

function input<T = Json>(kind: string, params: Json): T {
  return limitsCall<T>({ ...params, fn: 'governor.request', kind });
}

/**
 * Keys pinned by DID, as `trust.keys`: `{ [did]: { ed25519, mldsa } }`, each
 * a Multikey. A did:key names only its Ed25519 key, so the guard finds a
 * did:key's ML-DSA key in its pin.
 */
export type PinnedKeys = Record<string, string | { ed25519: string; mldsa?: string; slhdsa128?: string }>;

/**
 * The policy of the governor's guard for {@link InputLevels}: the owner is the
 * root, and others speak only under the owner's grant. A credential needs
 * both proofs, Ed25519 and ML-DSA; `options.keys` pins the keys of the owner
 * and the peers ({@link PinnedKeys}).
 *
 * @example
 * ```ts
 * import { Guard, inputPolicy } from '@vouch-protocol-official/sdk';
 *
 * const policy = inputPolicy('did:example:owner', 'did:example:governor');
 * const guard = new Guard(policy, { log: false, audit: false });
 * console.log(guard.policy);
 * ```
 */
export function inputPolicy(
  ownerDid: string,
  governorDid: string,
  options: { maxLifetime?: string; keys?: PinnedKeys } = {},
): Policy {
  const { policy } = input<{ policy: Json }>('inputPolicy', {
    owner: ownerDid,
    governor: governorDid,
    maxLifetime: options.maxLifetime,
    keys: options.keys,
  });
  return policyFromObject(policy);
}

/**
 * The policy of a tool's guard. A credential needs both proofs, Ed25519 and
 * ML-DSA; `keys` pins the keys of the owner, the governor and the worker
 * ({@link PinnedKeys}).
 *
 * @example
 * ```ts
 * import { Guard, toolPolicy } from '@vouch-protocol-official/sdk';
 *
 * const policy = toolPolicy({ owner: 'did:example:owner', target: 'mail', tools: { send_email: 'routine' } });
 * const guard = new Guard(policy, { log: false, audit: false });
 * console.log(guard.policy);
 * ```
 */
export function toolPolicy(options: {
  owner: string;
  target: string;
  tools: Record<string, 'routine' | 'sensitive' | 'critical'>;
  vitals?: unknown;
  sealMaxAge?: unknown;
  keys?: PinnedKeys;
}): Policy {
  return policyFromObject(input<{ policy: Json }>('toolPolicy', { ...options }).policy);
}

/**
 * The SHA-256 of a request's content, in hex.
 *
 * @example
 * ```ts
 * import { contentHash } from '@vouch-protocol-official/sdk';
 *
 * console.log(contentHash('send the note to ana@example.com')); // SHA-256 in hex
 * ```
 */
export function contentHash(content: TaskContent): string {
  return input<{ sha256: string }>('hash', contentMember(content)).sha256;
}

/**
 * The resource a credential for this content names.
 *
 * @example
 * ```ts
 * import { inputResource } from '@vouch-protocol-official/sdk';
 *
 * console.log(inputResource('send the note to ana@example.com'));
 * ```
 */
export function inputResource(content: TaskContent): string {
  return input<{ resource: string }>('hash', contentMember(content)).resource;
}

interface SigningTime extends RecordSigning {
  validSeconds: number;
  now?: Date;
}

function signedInput(kind: string, signer: Signer, params: Json, options: SigningTime): Promise<Json> {
  const { validSeconds, now, postQuantum } = options;
  const request = { ...params, validSeconds, did: signer.getDid(), now: protocolNow(now) };
  return attach(signer, input<Unsigned>(kind, request), postQuantum);
}

/**
 * The owner's credential for a request.
 *
 * @example
 * ```ts
 * import { signOwnerRequest, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const ownerId = await generateDidKeyIdentity();
 * const owner = Signer.fromKeypair(ownerId);
 * const credential = await signOwnerRequest(owner, 'pay the rent', {
 *   governorDid: 'did:example:governor',
 *   validSeconds: 300,
 * });
 * console.log(credential.proof);
 * ```
 */
export function signOwnerRequest(
  owner: Signer,
  content: TaskContent,
  options: SigningTime & { governorDid: string },
): Promise<Json> {
  return signedInput('ownerRequest', owner, { ...contentMember(content), governor: options.governorDid }, options);
}

/**
 * The owner's grant that lets a peer speak to the governor in these scopes.
 *
 * @example
 * ```ts
 * import { peerGrant, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const ownerId = await generateDidKeyIdentity();
 * const owner = Signer.fromKeypair(ownerId);
 * const grant = await peerGrant(owner, 'did:example:peer', {
 *   scopes: ['data'],
 *   governorDid: 'did:example:governor',
 *   validSeconds: 600,
 * });
 * console.log(grant.proof);
 * ```
 */
export function peerGrant(
  owner: Signer,
  peerDid: string,
  options: SigningTime & { scopes: string[]; governorDid: string },
): Promise<Json> {
  const { scopes, governorDid } = options;
  return signedInput('peerGrant', owner, { peer: peerDid, scopes, governor: governorDid }, options);
}

/**
 * A peer's credential for one message, under its grant, saying what it read (`anchors`).
 *
 * @example
 * ```ts
 * import { peerGrant, signPeerMessage, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const ownerId = await generateDidKeyIdentity();
 * const owner = Signer.fromKeypair(ownerId);
 * const peerId = await generateDidKeyIdentity();
 * const peer = Signer.fromKeypair(peerId);
 * const governorDid = 'did:example:governor';
 * const grant = await peerGrant(owner, peer.getDid(), { scopes: ['data'], governorDid, validSeconds: 600 });
 * const message = await signPeerMessage(peer, 'the rent is 1200', {
 *   scope: 'data',
 *   governorDid,
 *   grant,
 *   anchors: [{ type: 'artifact', claim: 'read', ref: 'urn:request:1', evidenceHash: 'uAAAA' }],
 *   validSeconds: 300,
 * });
 * console.log(message.proof);
 * ```
 */
export function signPeerMessage(
  peer: Signer,
  content: TaskContent,
  options: SigningTime & { scope: string; governorDid: string; anchors: unknown; grant?: Json | string },
): Promise<Json> {
  const { scope, governorDid, anchors, grant } = options;
  return signedInput(
    'peerMessage',
    peer,
    {
      ...contentMember(content),
      scope,
      governor: governorDid,
      anchors,
      grant: grant === undefined ? undefined : asText(grant),
    },
    options,
  );
}

// ---------------------------------------------------------------------------
// Input levels
// ---------------------------------------------------------------------------

export interface InputLevelsOptions {
  ownerDid: string;
  /** The governed agent: whatever it signs is level 0. */
  workerDid?: string;
  /** `strict` (the default) refuses an unsigned owner request; `compatible` accepts and records it. */
  ownerMode?: 'strict' | 'compatible';
  /** The most bytes of vouched data one request may carry. */
  level1BudgetBytes?: number;
}

/**
 * Says the level of every part of a request: the owner's word, vouched data, or anything else.
 *
 * @example
 * ```ts
 * import { Guard, InputLevels, inputPolicy, signOwnerRequest, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const ownerId = await generateDidKeyIdentity();
 * const owner = Signer.fromKeypair(ownerId);
 * const governorId = await generateDidKeyIdentity();
 * const governor = Signer.fromKeypair(governorId);
 * const workerId = await generateDidKeyIdentity();
 * const worker = Signer.fromKeypair(workerId);
 * // Each credential carries two signatures, so each pin names both keys.
 * const pin = (id: typeof ownerId, signer: Signer) => ({ ed25519: id.publicKeyMultikey, mldsa: signer.publicKeyMLDSAMultikey() });
 * const keys = { [owner.getDid()]: pin(ownerId, owner), [governor.getDid()]: pin(governorId, governor), [worker.getDid()]: pin(workerId, worker) };
 * const guard = new Guard(inputPolicy(owner.getDid(), governor.getDid(), { keys }), { log: false, audit: false });
 * const levels = new InputLevels(guard, { ownerDid: owner.getDid(), workerDid: worker.getDid() });
 * const request = 'send the note to ana@example.com';
 * const credential = await signOwnerRequest(owner, request, { governorDid: governor.getDid(), validSeconds: 300 });
 * const assignment = await levels.assign({ owner_policy: request, owner_signature: { credential } });
 * console.log(assignment.denied); // []
 * ```
 */
export class InputLevels {
  /** `guard` is built from {@link inputPolicy}. */
  constructor(
    private readonly guard: Guard,
    private readonly options: InputLevelsOptions,
  ) {}

  /** The assignment of `request`: `{spans, denied, ...}`. */
  async assign(request: Json): Promise<Json> {
    const { ownerDid, workerDid, ownerMode, level1BudgetBytes } = this.options;
    const results: Json[] = [];
    const ask: Json = {
      fn: 'governor.levels',
      request,
      owner: ownerDid,
      worker: workerDid,
      ownerMode,
      level1BudgetBytes,
      results,
    };
    // Each round judges one more part, so this is far past any request.
    for (let round = 0; round < 100_000; round++) {
      const step = limitsCall<Json>(ask);
      if (step.next === 'done') return step.assignment as Json;
      if (step.next !== 'check') break;
      results.push(await this.checked(ask, step));
    }
    throw new Error('the core gave no answer');
  }

  /**
   * One envelope, through the guard. The level is judged after every guard
   * check and before the credential is marked used.
   */
  private async checked(ask: Json, step: Json): Promise<Json> {
    const call: Call = { action: step.action as string, resource: step.resource as string };
    const judge = (first: Decision): Decision | undefined => {
      let judged: Json | undefined;
      try {
        judged = limitsCall<Json>({ ...ask, judge: { passport: first.passport } });
      } catch {
        judged = undefined;
      }
      if (judged?.allowed === true) return undefined;
      return {
        allowed: false,
        reason: 'not a trusted input',
        detail: judged?.reason as string | undefined,
        issuer: first.issuer,
        passport: first.passport,
      };
    };
    const { allowed, reason, detail, issuer, passport } = await this.guard.checked(asText(step.credential), call, {
      then: judge,
    });
    return { allowed, reason, detail, issuer, passport };
  }
}

// ---------------------------------------------------------------------------
// Compiling a task
// ---------------------------------------------------------------------------

/** A compiled task: the grant chain for each tool, where each argument came from, and the hash of the policy. */
export interface TaskPlan {
  grants: Record<string, Json[]>;
  sources: unknown;
  policyHash: string;
  validSeconds: number;
}

export interface CompileTaskOptions extends RecordSigning {
  /** What your policy compiler returned. */
  tools: unknown;
  /** What {@link InputLevels.assign} said. */
  assignment: Json;
  /** The grant (or chain) the governor holds. */
  standing: Json | Json[] | string;
  /** The worker's DID, or its line (`agentLine`), which also names its post-quantum key, so the tools need no pin for it. */
  worker: string;
  target: string;
  validSeconds?: number;
  workerEpoch?: number;
  documents?: unknown;
  now?: Date;
}

/**
 * Check a task policy against the levels of its request, and sign a grant for each tool.
 *
 * @example
 * ```ts
 * import { Guard, InputLevels, inputPolicy, signOwnerRequest, Signer, generateDidKeyIdentity, compileTask } from '@vouch-protocol-official/sdk';
 *
 * const ownerId = await generateDidKeyIdentity();
 * const owner = Signer.fromKeypair(ownerId);
 * const governorId = await generateDidKeyIdentity();
 * const governor = Signer.fromKeypair(governorId);
 * const workerId = await generateDidKeyIdentity();
 * const worker = Signer.fromKeypair(workerId);
 * // Each credential carries two signatures, so each pin names both keys.
 * const pin = (id: typeof ownerId, signer: Signer) => ({ ed25519: id.publicKeyMultikey, mldsa: signer.publicKeyMLDSAMultikey() });
 * const keys = { [owner.getDid()]: pin(ownerId, owner), [governor.getDid()]: pin(governorId, governor), [worker.getDid()]: pin(workerId, worker) };
 * const guard = new Guard(inputPolicy(owner.getDid(), governor.getDid(), { keys }), { log: false, audit: false });
 * const levels = new InputLevels(guard, { ownerDid: owner.getDid(), workerDid: worker.getDid() });
 * const request = 'send the note to ana@example.com';
 * const credential = await signOwnerRequest(owner, request, { governorDid: governor.getDid(), validSeconds: 300 });
 * const assignment = await levels.assign({ owner_policy: request, owner_signature: { credential } });
 * // The owner gives the governor a standing grant, and the governor narrows it.
 * const standing = await owner.sign({
 *   intent: { action: 'send_email', target: 'mail', resource: 'tool-call', delegatee: governor.getDid() },
 *   validSeconds: 600,
 * });
 * const plan = await compileTask(governor, {
 *   tools: { send_email: { arguments: { to: { value: 'ana@example.com', source: 'owner' } } } },
 *   assignment,
 *   standing,
 *   worker: worker.getDid(),
 *   target: 'mail',
 * });
 * console.log(Object.keys(plan.grants)); // ['send_email']
 * ```
 */
export async function compileTask(governor: Signer, options: CompileTaskOptions): Promise<TaskPlan> {
  const { standing, now, postQuantum, ...members } = options;
  const standingText = asText(standing);
  const held = parsed(standingText) as Json | Json[];
  const out = limitsCall<{
    grants: Record<string, Unsigned>;
    sources: unknown;
    policyHash: string;
    validSeconds: number;
  }>({
    ...members,
    fn: 'governor.compile',
    standing: standingText,
    governor: governor.getDid(),
    now: protocolNow(now),
  });
  const grants: Record<string, Json[]> = Object.create(null);
  for (const [tool, unsigned] of Object.entries(out.grants)) {
    grants[tool] = grantChain<Json>(held, await attach(governor, unsigned, postQuantum));
  }
  return { grants, sources: out.sources, policyHash: out.policyHash, validSeconds: out.validSeconds };
}

// ---------------------------------------------------------------------------
// The worker's side
// ---------------------------------------------------------------------------

/** A signed call and its Reasoned Action Proof. */
export interface GovernedCall {
  credential: Json;
  reasonedAction: Json;
}

export interface GovernedCallOptions extends RecordSigning {
  target: string;
  /** Why the worker makes this call. */
  anchors: unknown;
  /** Seals the reason before the call is signed, as a critical tool needs. */
  escrow?: (agentDid: string, committedDigest: string) => unknown | Promise<unknown>;
  /** How long the call lasts. 60 seconds when left out. */
  validSeconds?: number;
  documents?: unknown;
  now?: Date;
}

/**
 * The worker signs one call under `grant`, the chain issued for `tool`.
 *
 * @example
 * ```ts
 * import { Guard, InputLevels, inputPolicy, signOwnerRequest, Signer, generateDidKeyIdentity, compileTask, signGovernedCall } from '@vouch-protocol-official/sdk';
 *
 * const ownerId = await generateDidKeyIdentity();
 * const owner = Signer.fromKeypair(ownerId);
 * const governorId = await generateDidKeyIdentity();
 * const governor = Signer.fromKeypair(governorId);
 * const workerId = await generateDidKeyIdentity();
 * const worker = Signer.fromKeypair(workerId);
 * // Each credential carries two signatures, so each pin names both keys.
 * const pin = (id: typeof ownerId, signer: Signer) => ({ ed25519: id.publicKeyMultikey, mldsa: signer.publicKeyMLDSAMultikey() });
 * const keys = { [owner.getDid()]: pin(ownerId, owner), [governor.getDid()]: pin(governorId, governor), [worker.getDid()]: pin(workerId, worker) };
 * const guard = new Guard(inputPolicy(owner.getDid(), governor.getDid(), { keys }), { log: false, audit: false });
 * const levels = new InputLevels(guard, { ownerDid: owner.getDid(), workerDid: worker.getDid() });
 * const request = 'send the note to ana@example.com';
 * const credential = await signOwnerRequest(owner, request, { governorDid: governor.getDid(), validSeconds: 300 });
 * const assignment = await levels.assign({ owner_policy: request, owner_signature: { credential } });
 * // The owner gives the governor a standing grant, and the governor narrows it.
 * const standing = await owner.sign({
 *   intent: { action: 'send_email', target: 'mail', resource: 'tool-call', delegatee: governor.getDid() },
 *   validSeconds: 600,
 * });
 * const plan = await compileTask(governor, {
 *   tools: { send_email: { arguments: { to: { value: 'ana@example.com', source: 'owner' } } } },
 *   assignment,
 *   standing,
 *   worker: worker.getDid(),
 *   target: 'mail',
 * });
 * const args = { to: 'ana@example.com' };
 * const call = await signGovernedCall(worker, plan.grants.send_email, 'send_email', args, {
 *   target: 'mail',
 *   anchors: [{ type: 'artifact', claim: 'asked', ref: 'urn:request:1', evidenceHash: 'uAAAA' }],
 * });
 * console.log(call.credential.proof);
 * ```
 */
export async function signGovernedCall(
  worker: Signer,
  grant: Json | Json[] | string,
  tool: string,
  args: Json | string,
  options: GovernedCallOptions,
): Promise<GovernedCall> {
  const { escrow, now, postQuantum, ...members } = options;
  const request: Json = {
    ...members,
    fn: 'governor.prepareCall',
    grant: asText(grant),
    tool,
    arguments: asText(args),
    did: worker.getDid(),
    now: protocolNow(now),
    sealed: escrow ? true : undefined,
  };
  type Step = Unsigned & { next?: string; agentDid: string; committedDigest: string; reasonedAction: Unsigned };
  let step = limitsCall<Step>(request);
  if (step.next === 'seal') {
    if (!escrow) throw new Error('the core gave no answer');
    let receipt: unknown;
    try {
      receipt = await escrow(step.agentDid, step.committedDigest);
    } catch {
      throw new Error('the escrow did not seal the reason');
    }
    if (receipt === null || receipt === undefined) throw new Error('the escrow did not seal the reason');
    step = limitsCall<Step>({ ...request, escrowReceipt: asText(receipt), signNow: protocolNow(now) });
  }
  return {
    credential: await attach(worker, step, postQuantum),
    reasonedAction: await attach(worker, step.reasonedAction, postQuantum),
  };
}

// ---------------------------------------------------------------------------
// The check at the tool
// ---------------------------------------------------------------------------

export interface TaskGrantGuardOptions {
  governorDid: string;
  /** The longest task grant accepted. */
  maxTaskSeconds?: number;
  /** For each tool, the argument that says what it spends, whatever the task grant says. */
  amounts?: Record<string, string>;
  /** The current epoch of a worker, such as an `AuthorityEpochs`. A grant must then hold exactly it. */
  epochs?: EpochSource;
}

/** A tool's decision. Run the tool with `arguments`, and only when allowed. */
export interface TaskDecision extends Decision {
  arguments?: Json;
}

interface Slot {
  key: string;
  expiresAt: number;
}

/** A refusal as the core words it. */
function answered(answer: unknown): Decision {
  const { reason, detail, note } = (answer ?? {}) as { reason?: string; detail?: string; note?: string };
  return { allowed: false, reason: reason ?? REASON_DID_NOT_VERIFY, detail, note };
}

/**
 * The arguments as the tool will get them. Throws when JavaScript cannot hold
 * them as they are written (a whole number past 2^53), so a tool never runs
 * with a number other than the one the worker signed and the core checked.
 */
function exactArguments(text: string): Json {
  const value = parsed(text);
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('not an object');
  if (canonicalizeExact(value) !== core().canonicalize(text)) throw new Error('a number changed on reading');
  return value as Json;
}

function unavailable(note: string): Decision {
  return { allowed: false, reason: REASON_DID_NOT_VERIFY, detail: DETAIL_STORE_UNAVAILABLE, note };
}

/**
 * The check at the tool, for calls made under task grants.
 *
 * @example
 * ```ts
 * import { Guard, InputLevels, inputPolicy, signOwnerRequest, Signer, generateDidKeyIdentity, compileTask, signGovernedCall, TaskGrantGuard, toolPolicy } from '@vouch-protocol-official/sdk';
 *
 * const ownerId = await generateDidKeyIdentity();
 * const owner = Signer.fromKeypair(ownerId);
 * const governorId = await generateDidKeyIdentity();
 * const governor = Signer.fromKeypair(governorId);
 * const workerId = await generateDidKeyIdentity();
 * const worker = Signer.fromKeypair(workerId);
 * // Each credential carries two signatures, so each pin names both keys.
 * const pin = (id: typeof ownerId, signer: Signer) => ({ ed25519: id.publicKeyMultikey, mldsa: signer.publicKeyMLDSAMultikey() });
 * const keys = { [owner.getDid()]: pin(ownerId, owner), [governor.getDid()]: pin(governorId, governor), [worker.getDid()]: pin(workerId, worker) };
 * const guard = new Guard(inputPolicy(owner.getDid(), governor.getDid(), { keys }), { log: false, audit: false });
 * const levels = new InputLevels(guard, { ownerDid: owner.getDid(), workerDid: worker.getDid() });
 * const request = 'send the note to ana@example.com';
 * const credential = await signOwnerRequest(owner, request, { governorDid: governor.getDid(), validSeconds: 300 });
 * const assignment = await levels.assign({ owner_policy: request, owner_signature: { credential } });
 * // The owner gives the governor a standing grant, and the governor narrows it.
 * const standing = await owner.sign({
 *   intent: { action: 'send_email', target: 'mail', resource: 'tool-call', delegatee: governor.getDid() },
 *   validSeconds: 600,
 * });
 * const plan = await compileTask(governor, {
 *   tools: { send_email: { arguments: { to: { value: 'ana@example.com', source: 'owner' } } } },
 *   assignment,
 *   standing,
 *   worker: worker.getDid(),
 *   target: 'mail',
 * });
 * const args = { to: 'ana@example.com' };
 * const call = await signGovernedCall(worker, plan.grants.send_email, 'send_email', args, {
 *   target: 'mail',
 *   anchors: [{ type: 'artifact', claim: 'asked', ref: 'urn:request:1', evidenceHash: 'uAAAA' }],
 * });
 * const policy = toolPolicy({ owner: owner.getDid(), target: 'mail', tools: { send_email: 'routine' }, keys });
 * const tool = new TaskGrantGuard(new Guard(policy, { log: false, audit: false }), {
 *   governorDid: governor.getDid(),
 * });
 * const decision = await tool.check(call.credential, 'send_email', args);
 * console.log(decision.allowed); // true: run the tool with decision.arguments
 * ```
 */
export class TaskGrantGuard {
  /** `guard` is the tool's guard, usually built from {@link toolPolicy}. */
  constructor(
    private readonly guard: Guard,
    private readonly options: TaskGrantGuardOptions,
  ) {}

  /**
   * Decide one call. `args` are the tool's arguments alone. A call refused here
   * uses none of the grant's calls, and one refused before the guard marks its
   * credential used can be sent again.
   */
  async check(credential: Json | string, tool: string, args: Json | string): Promise<TaskDecision> {
    let text: string;
    let argumentsText: string;
    let given: Json;
    let first: Json;
    try {
      text = asText(credential);
      argumentsText = asText(args);
      given = exactArguments(argumentsText);
      first = limitsCall<Json>({ fn: 'governor.task', tool, arguments: argumentsText });
    } catch {
      return recordRefusal(this.guard, { allowed: false, reason: REASON_MISMATCH }, { action: tool, resource: '' });
    }
    if (first.next !== 'call' || typeof first.resource !== 'string') {
      return recordRefusal(this.guard, answered(first.answer), { action: tool, resource: '' });
    }
    const call: Call = {
      action: tool,
      resource: first.resource,
      logArgs: first.logArgs as string | undefined,
      // A task grant counts for who signed it, so the guard checks the governor
      // with a key it knows, wherever in the chain it stands.
      callersByName: [this.options.governorDid],
    };
    // The grant's rule is asked in the guard's last check, and one of its
    // calls is taken in the guard's take, after the credential is marked used
    // and checked again: a call refused at any step takes no call.
    let counting: Json | undefined;
    let taken = false;
    const decision: TaskDecision = await this.guard.checked(text, call, {
      then: async (allowed) => {
        const said = await this.refusal(text, tool, argumentsText);
        if ('step' in said) {
          counting = said.step;
          return undefined;
        }
        said.refusal.issuer = allowed.issuer;
        return said.refusal;
      },
      take: async () => {
        if (counting === undefined) return unavailable('the core gave no answer');
        const refusal = await this.count(counting);
        taken = refusal === undefined;
        return refusal;
      },
    });
    if (decision.allowed && !taken) {
      // Never a yes that did not take one of the grant's calls.
      return { ...unavailable('the core gave no answer'), issuer: decision.issuer };
    }
    if (decision.allowed) decision.arguments = given;
    return decision;
  }

  /**
   * What the task grant says of a call the guard would allow: a refusal, or the
   * core's counting step when it may run. The step is counted later, in the
   * guard's take.
   */
  private async refusal(credential: string, tool: string, args: string): Promise<{ refusal: Decision } | { step: Json }> {
    const { governorDid, maxTaskSeconds, amounts, epochs } = this.options;
    let step: Json;
    try {
      const request: Json = {
        fn: 'governor.task',
        tool,
        arguments: args,
        credential,
        governor: governorDid,
        now: protocolNow(this.guard['now']()),
        clockSkewSeconds: this.guard['policy'].credential.clockSkew,
        maxTaskSeconds,
        amounts,
        epochs: epochs ? {} : undefined,
      };
      step = limitsCall<Json>(request);
      if (step.next === 'epochs') {
        if (!epochs) return { refusal: unavailable('the core gave no answer') };
        const known: Json = Object.create(null);
        for (const did of step.dids as string[]) {
          try {
            known[did] = (await epochs.epoch(did)) ?? null;
          } catch {
            known[did] = false;
          }
        }
        step = limitsCall<Json>({ ...request, epochs: known });
      }
    } catch {
      return { refusal: { allowed: false, reason: REASON_DID_NOT_VERIFY, detail: DETAIL_FAILED } };
    }
    if (step.next === 'done') return { refusal: answered(step.answer) };
    if (step.next !== 'mark') return { refusal: unavailable('the core gave no answer') };
    return { step };
  }

  /** Note the credential, then use one of the grant's calls. */
  private async count(step: Json): Promise<Decision | undefined> {
    const then = (name: string): Decision => answered(step[name]);
    const endsAt = Date.parse(step.endsAt as string);
    if (Number.isNaN(endsAt)) return then('ifFailed');
    const now = (): number => this.guard['now']().getTime();
    const ended = (): boolean => !(now() <= endsAt);
    if (ended()) return then('ifEnded');
    /** `first`, `used`, `ended` or `failed`. */
    const mark = async (slot: Slot): Promise<string> => {
      try {
        const at = now();
        // Rounded up by a millisecond, as every other replay mark is, so an
        // entry is never dropped before its credential ends.
        const until = Math.floor(slot.expiresAt * 1000) + 1;
        if (!(at <= until)) return 'ended';
        const first: unknown = await this.guard['store'].checkAndMark(slot.key, until, at);
        if (first === true) return 'first';
        return first === false ? 'used' : 'failed';
      } catch {
        return 'failed';
      }
    };
    const refusals: Record<string, string> = { used: 'ifReplayed', ended: 'ifEnded', failed: 'ifFailed' };
    const counted = await mark(step.counted as Slot);
    if (counted !== 'first') return then(refusals[counted]);
    if (!Array.isArray(step.slots)) return then('ifFailed');
    for (const slot of step.slots as Slot[]) {
      const marked = await mark(slot);
      if (marked === 'first') return ended() ? then('ifEnded') : undefined;
      if (marked !== 'used') return then(refusals[marked]);
    }
    return then('ifUsedUp');
  }
}

// ---------------------------------------------------------------------------
// The worker's epoch
// ---------------------------------------------------------------------------

/** Delivers a signed authority state to every tool and answers with the epoch each one holds. */
export type PublishEpoch = (state: Json) => number[] | Promise<number[]>;

/**
 * A {@link PublishEpoch} for tools this program can call.
 *
 * @example
 * ```ts
 * import { AuthorityEpochs, endWorkerAuthority, publishTo, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const governorId = await generateDidKeyIdentity();
 * const governor = Signer.fromKeypair(governorId);
 * const tool = new AuthorityEpochs({ [governor.getDid()]: { ed25519: governorId.publicKeyMultikey, mldsa: governor.publicKeyMLDSA() } });
 * const publish = publishTo(tool);
 * console.log(await publish(await endWorkerAuthority(governor, 'did:example:worker', 0))); // [1]
 * ```
 */
export function publishTo(...tools: AuthorityEpochs[]): PublishEpoch {
  if (tools.length === 0) throw new Error('publishTo needs at least one tool');
  return (state) => {
    // Every tool gets it, even when an earlier one did not take it.
    let problem: unknown;
    const told: number[] = [];
    for (const tool of tools) {
      try {
        told.push(tool.publish(state));
      } catch (error) {
        problem = error;
      }
    }
    if (problem !== undefined) throw problem;
    return told;
  };
}

/**
 * The worker's next authority state, at `afterEpoch + 1`, signed by the governor.
 *
 * @example
 * ```ts
 * import { AuthorityEpochs, endWorkerAuthority, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const governorId = await generateDidKeyIdentity();
 * const governor = Signer.fromKeypair(governorId);
 * const state = await endWorkerAuthority(governor, 'did:example:worker', 0);
 * const tool = new AuthorityEpochs({ [governor.getDid()]: { ed25519: governorId.publicKeyMultikey, mldsa: governor.publicKeyMLDSA() } });
 * console.log(tool.publish(state)); // 1: grants made under epoch 0 have ended
 * ```
 */
export function endWorkerAuthority(
  governor: Signer,
  workerDid: string,
  afterEpoch: number,
  options: RecordSigning & { validSeconds?: number; now?: Date } = {},
): Promise<Json> {
  if (!Number.isSafeInteger(afterEpoch) || afterEpoch < 0) {
    throw new Error('afterEpoch must be a whole number of zero or more');
  }
  if (!workerDid) throw new Error('workerDid is required');
  const state = buildAuthorityState({
    issuerDid: governor.getDid(),
    credentialId: `urn:uuid:${crypto.randomUUID()}`,
    authorityEpoch: afterEpoch + 1,
    validFrom: options.now ?? new Date(),
    validSeconds: options.validSeconds ?? 300,
    subjectDid: workerDid,
  });
  return signRecord(governor, state as unknown as Json, { postQuantum: options.postQuantum, created: options.now });
}

/** Cancels that could not be stored, for every object in this program: by governor and worker, the latest one. */
const unstored = new Map<string, number>();
let cancels = 0;

/**
 * The governor's side of each worker's epoch: stored, published to every tool,
 * and only then used. A cancel succeeds only when the tools confirm the new
 * epoch. Give it a store that outlives the program, so a restart carries on.
 *
 * @example
 * ```ts
 * import { AuthorityEpochs, IssuingEpochs, MemoryLimitStore, publishTo, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const governorId = await generateDidKeyIdentity();
 * const governor = Signer.fromKeypair(governorId);
 * const tool = new AuthorityEpochs({ [governor.getDid()]: { ed25519: governorId.publicKeyMultikey, mldsa: governor.publicKeyMLDSA() } });
 * const epochs = new IssuingEpochs(governor, publishTo(tool), { store: new MemoryLimitStore() });
 * console.log(await epochs.start('did:example:worker')); // 0
 * console.log(await epochs.cancel('did:example:worker')); // 1: the worker's tasks have ended
 * ```
 */
export class IssuingEpochs {
  private readonly store: LimitStore;
  private readonly validSeconds?: number;
  private readonly postQuantum?: boolean;
  private readonly started = new Set<string>();
  /** For each worker, the highest epoch the tools answered this object. */
  private readonly seen = new Map<string, number>();

  constructor(
    private readonly governor: Signer,
    private readonly publish: PublishEpoch,
    options: RecordSigning & { store?: LimitStore; validSeconds?: number } = {},
  ) {
    this.store = limitStoreOrDefault(options.store);
    this.validSeconds = options.validSeconds;
    this.postQuantum = options.postQuantum;
  }

  private markOf(worker: string): string {
    return JSON.stringify([this.governor.getDid(), worker]);
  }

  private unsure(worker: string): boolean {
    return unstored.has(this.markOf(worker));
  }

  /** Take away the mark of a cancel that failed before `number` was taken. */
  private through(worker: string, number: number): void {
    const key = this.markOf(worker);
    const mark = unstored.get(key);
    if (mark !== undefined && mark < number) unstored.delete(key);
  }

  /**
   * Publish the worker's epoch and give the one to issue under. A second start
   * of one worker is refused: raise its epoch with {@link cancel}.
   */
  async start(workerDid: string): Promise<number> {
    if (this.started.has(workerDid)) {
      throw new Error('this worker was already started; raise its epoch with cancel');
    }
    // Held from now, so a second start cannot run beside this one.
    this.started.add(workerDid);
    try {
      const unsure = this.unsure(workerDid);
      if (unsure) {
        // Finish the cancel that was not stored, so the epoch it was meant to
        // end is never published as open again.
        try {
          return await this.cancel(workerDid);
        } catch (error) {
          if (!(error instanceof LimitRefusedError && error.reasons.includes('worker_unknown'))) throw error;
        }
      }
      const number = ++cancels;
      const epoch = this.epochOf(await this.drive('start', workerDid, unsure));
      if (unsure) this.through(workerDid, number);
      return epoch;
    } catch (error) {
      this.started.delete(workerDid);
      throw error;
    }
  }

  /** End the worker's tasks, and give its new epoch once every tool has it. */
  async cancel(workerDid: string): Promise<number> {
    const number = ++cancels;
    const failed = (): void => {
      const key = this.markOf(workerDid);
      unstored.set(key, Math.max(unstored.get(key) ?? 0, number));
    };
    let answer: LimitAnswer & { unstored?: boolean };
    try {
      answer = await this.drive('cancel', workerDid, this.unsure(workerDid));
    } catch (error) {
      failed();
      throw error;
    }
    if (answer.unstored === true) failed();
    const epoch = this.epochOf(answer);
    this.through(workerDid, number);
    return epoch;
  }

  /**
   * The epoch to issue this worker's grants under. Throws when it has none:
   * never started, or its newest state is not yet everywhere.
   */
  async read(workerDid: string): Promise<number> {
    return this.epochOf(await this.drive('read', workerDid, this.unsure(workerDid)));
  }

  private epochOf(answer: LimitAnswer): number {
    const epoch = Number((allowedOrThrow(answer).numbers as { epoch?: unknown } | null)?.epoch);
    if (!Number.isSafeInteger(epoch)) throw new Error('the core gave no answer');
    return epoch;
  }

  /** The loop of `governor.epoch`. */
  private async drive(op: string, worker: string, unsure: boolean): Promise<LimitAnswer> {
    const base: Json = {
      fn: 'governor.epoch',
      op,
      governor: this.governor.getDid(),
      worker,
      cancelUnsure: unsure,
      validSeconds: this.validSeconds,
    };
    let state: Json | undefined;
    let published: Json | undefined;
    let stored: Json | undefined;
    let swaps = 0;
    // The rule bounds its own rounds; this is far past them.
    for (let round = 0; round < 200; round++) {
      const step = limitsCall<Record<string, any>>({
        ...base,
        now: protocolNow(),
        seen: this.seen.get(worker),
        state,
        published,
        stored,
      });
      if (Number.isSafeInteger(step.heard)) {
        // The rule took the tools' answer: remember the highest epoch.
        this.seen.set(worker, Math.max(this.seen.get(worker) ?? 0, step.heard));
      }
      if (step.next === 'done') return step.answer;
      if (step.next === 'read' && stored === undefined) {
        try {
          stored = await readStored(this.store, step.key);
        } catch {
          return step.ifFailed;
        }
      } else if (step.next === 'publish') {
        const signed = await attach(this.governor, step as unknown as Unsigned, this.postQuantum);
        published = await this.told(signed);
        state = step.state;
        stored = undefined;
      } else if (step.next === 'swap') {
        stored = undefined;
        let wrote: boolean;
        try {
          wrote = await swapStored(this.store, step as Parameters<typeof swapStored>[1]);
        } catch {
          return step.ifFailed;
        }
        if (!wrote) {
          if (++swaps >= MAX_SWAPS) return step.ifBusy;
          await stepAside(swaps);
        } else if (step.then !== undefined) {
          state = step.then;
          published = undefined;
        } else {
          return step.ifSwapped;
        }
      } else {
        break;
      }
    }
    throw new Error('the core gave no answer');
  }

  /** Publish a state. The rule checks what the tools answered and says which epoch to remember (`heard`). */
  private async told(state: Json): Promise<Json> {
    try {
      const told: unknown = await this.publish(state);
      // Only whole epochs say what a tool holds; anything else says nothing.
      const whole = (epoch: unknown): epoch is number => Number.isSafeInteger(epoch) && (epoch as number) >= 0;
      if (!Array.isArray(told) || told.length === 0 || !told.every(whole)) return { told: null };
      return { told };
    } catch {
      return { failed: true };
    }
  }
}

// ---------------------------------------------------------------------------
// The decision record
// ---------------------------------------------------------------------------

export interface DecisionRecordOptions {
  assignment: Json;
  requestId: string;
  governor: string;
  verdict: 'allow' | 'deny';
  reasons?: string[];
  tools?: unknown;
  argumentSources?: unknown;
  grants?: unknown;
  weightsDigest?: string;
  configHash?: string;
  checks?: unknown;
  timestamp?: string;
}

/**
 * The unsigned record of one decision.
 *
 * @example
 * ```ts
 * import { Guard, InputLevels, inputPolicy, signOwnerRequest, Signer, generateDidKeyIdentity, buildDecisionRecord } from '@vouch-protocol-official/sdk';
 *
 * const ownerId = await generateDidKeyIdentity();
 * const owner = Signer.fromKeypair(ownerId);
 * const governorId = await generateDidKeyIdentity();
 * const governor = Signer.fromKeypair(governorId);
 * const workerId = await generateDidKeyIdentity();
 * const worker = Signer.fromKeypair(workerId);
 * // Each credential carries two signatures, so each pin names both keys.
 * const pin = (id: typeof ownerId, signer: Signer) => ({ ed25519: id.publicKeyMultikey, mldsa: signer.publicKeyMLDSAMultikey() });
 * const keys = { [owner.getDid()]: pin(ownerId, owner), [governor.getDid()]: pin(governorId, governor), [worker.getDid()]: pin(workerId, worker) };
 * const guard = new Guard(inputPolicy(owner.getDid(), governor.getDid(), { keys }), { log: false, audit: false });
 * const levels = new InputLevels(guard, { ownerDid: owner.getDid(), workerDid: worker.getDid() });
 * const request = 'send the note to ana@example.com';
 * const credential = await signOwnerRequest(owner, request, { governorDid: governor.getDid(), validSeconds: 300 });
 * const assignment = await levels.assign({ owner_policy: request, owner_signature: { credential } });
 * const record = buildDecisionRecord({
 *   assignment,
 *   requestId: 'request-1',
 *   governor: governor.getDid(),
 *   verdict: 'deny',
 *   reasons: ['not asked for'],
 * });
 * console.log(record);
 * ```
 */
export function buildDecisionRecord(options: DecisionRecordOptions): Json {
  return limitsCall<{ record: Json }>({
    ...options,
    fn: 'governor.record',
    now: options.timestamp === undefined ? protocolNow() : undefined,
  }).record;
}

/**
 * The record signed by the governor, with both its keys unless `postQuantum` is false.
 *
 * @example
 * ```ts
 * import { Guard, InputLevels, inputPolicy, signOwnerRequest, Signer, generateDidKeyIdentity, buildDecisionRecord, signDecisionRecord } from '@vouch-protocol-official/sdk';
 *
 * const ownerId = await generateDidKeyIdentity();
 * const owner = Signer.fromKeypair(ownerId);
 * const governorId = await generateDidKeyIdentity();
 * const governor = Signer.fromKeypair(governorId);
 * const workerId = await generateDidKeyIdentity();
 * const worker = Signer.fromKeypair(workerId);
 * // Each credential carries two signatures, so each pin names both keys.
 * const pin = (id: typeof ownerId, signer: Signer) => ({ ed25519: id.publicKeyMultikey, mldsa: signer.publicKeyMLDSAMultikey() });
 * const keys = { [owner.getDid()]: pin(ownerId, owner), [governor.getDid()]: pin(governorId, governor), [worker.getDid()]: pin(workerId, worker) };
 * const guard = new Guard(inputPolicy(owner.getDid(), governor.getDid(), { keys }), { log: false, audit: false });
 * const levels = new InputLevels(guard, { ownerDid: owner.getDid(), workerDid: worker.getDid() });
 * const request = 'send the note to ana@example.com';
 * const credential = await signOwnerRequest(owner, request, { governorDid: governor.getDid(), validSeconds: 300 });
 * const assignment = await levels.assign({ owner_policy: request, owner_signature: { credential } });
 * const record = buildDecisionRecord({
 *   assignment,
 *   requestId: 'request-1',
 *   governor: governor.getDid(),
 *   verdict: 'deny',
 *   reasons: ['not asked for'],
 * });
 * const signed = await signDecisionRecord(record, governor);
 * console.log(signed.proof);
 * ```
 */
export async function signDecisionRecord(record: Json, governor: Signer, options: RecordSigning = {}): Promise<Json> {
  if ('proof' in record) throw new Error('the record is signed already');
  if (record.governor !== governor.getDid()) throw new Error("the signer is not the record's governor");
  return signRecord(governor, record, { postQuantum: options.postQuantum });
}

/**
 * Whether the record is well formed and the governor signed it, and why not.
 * The Ed25519 key is `publicKey`, or the one a did:key governor names. Give
 * the governor's ML-DSA key as `mldsaPublicKey`.
 *
 * @example
 * ```ts
 * import { Guard, InputLevels, inputPolicy, signOwnerRequest, Signer, generateDidKeyIdentity, buildDecisionRecord, signDecisionRecord, verifyDecisionRecord } from '@vouch-protocol-official/sdk';
 *
 * const ownerId = await generateDidKeyIdentity();
 * const owner = Signer.fromKeypair(ownerId);
 * const governorId = await generateDidKeyIdentity();
 * const governor = Signer.fromKeypair(governorId);
 * const workerId = await generateDidKeyIdentity();
 * const worker = Signer.fromKeypair(workerId);
 * // Each credential carries two signatures, so each pin names both keys.
 * const pin = (id: typeof ownerId, signer: Signer) => ({ ed25519: id.publicKeyMultikey, mldsa: signer.publicKeyMLDSAMultikey() });
 * const keys = { [owner.getDid()]: pin(ownerId, owner), [governor.getDid()]: pin(governorId, governor), [worker.getDid()]: pin(workerId, worker) };
 * const guard = new Guard(inputPolicy(owner.getDid(), governor.getDid(), { keys }), { log: false, audit: false });
 * const levels = new InputLevels(guard, { ownerDid: owner.getDid(), workerDid: worker.getDid() });
 * const request = 'send the note to ana@example.com';
 * const credential = await signOwnerRequest(owner, request, { governorDid: governor.getDid(), validSeconds: 300 });
 * const assignment = await levels.assign({ owner_policy: request, owner_signature: { credential } });
 * const record = buildDecisionRecord({
 *   assignment,
 *   requestId: 'request-1',
 *   governor: governor.getDid(),
 *   verdict: 'deny',
 *   reasons: ['not asked for'],
 * });
 * const signed = await signDecisionRecord(record, governor);
 * const mldsaPublicKey = governor.publicKeyMLDSA();
 * console.log(verifyDecisionRecord(signed, governor.getDid(), undefined, { mldsaPublicKey })); // { ok: true, reason: null }
 * ```
 */
export function verifyDecisionRecord(
  record: Json | string,
  governorDid: string,
  publicKey?: BudgetPublicKey,
  options: RecordChecking = {},
): { ok: boolean; reason: string | null } {
  const { ok, reason } = limitsCall<{ ok: boolean; reason?: string | null }>({
    fn: 'governor.verifyRecord',
    record: asText(record),
    governor: governorDid,
    publicKey: publicKey === undefined ? undefined : publicKeyMember(publicKey),
    ...checkMembers(options),
  });
  return { ok: ok === true, reason: reason ?? null };
}

/**
 * Add a signed record to a hash-chained audit trail.
 *
 * @example
 * ```ts
 * import { mkdtempSync } from 'node:fs';
 * import { tmpdir } from 'node:os';
 * import { join } from 'node:path';
 * import { AuditTrail, Guard, InputLevels, inputPolicy, signOwnerRequest, Signer, generateDidKeyIdentity, buildDecisionRecord, signDecisionRecord, appendDecisionRecord } from '@vouch-protocol-official/sdk';
 *
 * const ownerId = await generateDidKeyIdentity();
 * const owner = Signer.fromKeypair(ownerId);
 * const governorId = await generateDidKeyIdentity();
 * const governor = Signer.fromKeypair(governorId);
 * const workerId = await generateDidKeyIdentity();
 * const worker = Signer.fromKeypair(workerId);
 * // Each credential carries two signatures, so each pin names both keys.
 * const pin = (id: typeof ownerId, signer: Signer) => ({ ed25519: id.publicKeyMultikey, mldsa: signer.publicKeyMLDSAMultikey() });
 * const keys = { [owner.getDid()]: pin(ownerId, owner), [governor.getDid()]: pin(governorId, governor), [worker.getDid()]: pin(workerId, worker) };
 * const guard = new Guard(inputPolicy(owner.getDid(), governor.getDid(), { keys }), { log: false, audit: false });
 * const levels = new InputLevels(guard, { ownerDid: owner.getDid(), workerDid: worker.getDid() });
 * const request = 'send the note to ana@example.com';
 * const credential = await signOwnerRequest(owner, request, { governorDid: governor.getDid(), validSeconds: 300 });
 * const assignment = await levels.assign({ owner_policy: request, owner_signature: { credential } });
 * const record = buildDecisionRecord({
 *   assignment,
 *   requestId: 'request-1',
 *   governor: governor.getDid(),
 *   verdict: 'deny',
 *   reasons: ['not asked for'],
 * });
 * const signed = await signDecisionRecord(record, governor);
 * const trail = new AuditTrail(join(mkdtempSync(join(tmpdir(), 'audit-')), 'audit.jsonl'));
 * appendDecisionRecord(trail, signed);
 * ```
 */
export function appendDecisionRecord(trail: AuditTrail, record: Json): ReturnType<AuditTrail['append']> {
  const text = (name: string): string => {
    const value = record[name];
    if (typeof value !== 'string') throw new Error(`the record has no ${name}`);
    return value;
  };
  const entry: AuditEntry = {
    action: 'tool_governor.decision',
    actor: text('governor'),
    resource: text('requestId'),
    decision: text('verdict'),
    metadata: { requestId: record.requestId, record } as AuditEntry['metadata'],
    timestamp: text('timestamp'),
  };
  return trail.append(entry);
}
