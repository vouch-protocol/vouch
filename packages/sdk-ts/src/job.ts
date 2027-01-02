/**
 * Job cards: one owner-signed grant for a whole job.
 *
 * You give your agent one prompt. A job card says what the agent, and every
 * helper it makes, is free to do, may do only so many times, and must ask
 * you about first. You sign it once. Each tool sits behind a guard, which
 * checks each call against the card and counts it in one place, so the whole
 * family shares one set of limits. A tool called as a plain function, with no
 * guard, is not checked: put a guard in front of it.
 *
 * Every rule is the Rust core's (`jobRules` in core-wasm), so TypeScript
 * decides exactly as Python and the other SDKs do: the suggester (no model,
 * the same bytes every time), the card's text form and screen, the call
 * resource, the guard's job step, the counter's take and the family view.
 * This file only turns TypeScript values into the core's requests, and keeps
 * a counter in memory. An owner signs a card with `AgentIdentity.jobCard`;
 * the SDK uses the other functions here itself.
 */

import type { AgentIdentity } from './agent';
import { ruleCall } from './core';
import { attachSignature, prepareProof } from './data-integrity';
import { mldsaSuiteOfPublic } from './data-integrity-hybrid';
import { delegateeMembers } from './grant-chain';
import { cardIdOf } from './operator-grant';
import { requiresPostQuantum, signsPostQuantum } from './pq-defaults';
import type { Signer } from './signer';
import type { Intent } from './types';
import type { VouchCredential } from './vc';

/** What every job resource starts with. */
export const JOB_RESOURCE_PREFIX = 'job:';

/** A signed call (`guard.checkCall`) that is not `{action, arguments, credential}` (the core's words). */
export const DETAIL_SIGNED_CALL =
  'a signed call holds a tool name, its arguments and a credential, and nothing else';

/** A card body: `{title, endsIn, lines}`, as the suggester gives it and the owner edits it. */
export interface JobCardBody {
  title: string;
  /** Seconds the card lasts, 60 to 86400. */
  endsIn: number;
  lines: JobCardLine[];
  /** Store ids of the devices that count on their own (the card's `countedAt.alone`). */
  alone?: string[];
}

/** One line of a card: free (no `max`, `total` or `ask`), limited, or ask-first. */
export interface JobCardLine {
  id?: string;
  action: string;
  where?: Record<string, { within: string } | { value: unknown } | { oneOf: unknown[] }>;
  different?: string;
  max?: number;
  total?: { argument: string; max: number };
  ask?: boolean;
  /** A limited line's parts for devices that count on their own: `{store id: n}`. */
  shares?: Record<string, number>;
}

/** A tool as the suggester reads it. */
export interface JobTool {
  name: string;
  label?: string;
  /** Read for its words only, to tell what data the tool reaches (pay, health, personal, secrets). Never shown. */
  description?: string;
  group?: 'free' | 'limited' | 'ask';
  arguments?: string[];
  hints?: { readOnly?: boolean; destructive?: boolean };
}

/** The owner's contacts, whose values a card may pin when the prompt names them. */
export interface JobContact {
  name: string;
  values: Record<string, unknown>;
}

/**
 * What the suggester reads: the owner's prompt, the agent's tools and the owner's own contacts.
 * The owner's rules are the ceiling, and the prompt only narrows them: each tool's `group`, and
 * `policy` (the guard's policy, JSON text or an object) when given, read for `agentDid`'s block
 * and the `*` block at `target`.
 */
export interface JobSuggestRequest {
  prompt: string;
  tools: JobTool[];
  contacts?: JobContact[];
  workspace?: string;
  policy?: string | Record<string, unknown>;
  agentDid?: string;
  target?: string;
}

/** The core's job step for one call (see `job.check`). */
export type JobCheck = Record<string, unknown> & { kind: string };

/** A counter's answer for one call: `{answer, full?, request?, usedApproval?}`. */
export type JobTaken = Record<string, unknown> & { answer: string };

/** The guard's decision from a check and a counter's answer. */
export interface JobDecision {
  allowed: boolean;
  code?: string;
  reason?: string;
  detail?: string;
  /** Why the counter gave no answer. For the owner's log: the caller is not told it. */
  note?: string;
  [name: string]: unknown;
}

/**
 * Run the core's job rule `fn` (such as `job.check`) on `request`.
 *
 * @throws Error the core refused the request; the message says why.
 */
export function jobRule<T = Record<string, unknown>>(fn: string, request: Record<string, unknown> = {}): T {
  return ruleCall<T>('jobRules', { fn, ...request });
}

/** A protocol time (`YYYY-MM-DDTHH:MM:SSZ`) for now or `moment`. */
export function jobTime(moment: Date = new Date()): string {
  return moment.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

/** A fresh `cardId` and `storeId`, 16 random bytes each. */
export function newJobIds(): { cardId: string; storeId: string } {
  return jobRule('job.newIds');
}

/**
 * A draft card for the owner to check, from a prompt and a tool list, with one
 * plain line of why for each placement. The main way is for the owner to write
 * the limits (`jobCardFromText`). The draft comes from word rules, with no model,
 * and it does not understand the prompt: a tool the prompt does not clearly name
 * asks first, private and secret data is never free unless the owner's rules say
 * so, broad tools such as `run_sql` ask first, and a prompt too vague to go on puts
 * every tool in ask-first and gives one short `question`. The same input gives the
 * same bytes, in any tool order.
 */
export function suggestJobCard(request: JobSuggestRequest): { body: JobCardBody; why: string[]; question?: string } {
  return jobRule('job.suggest', { ...request });
}

/**
 * A card body your own model proposed, put through the suggester's floor:
 * anything it loosens (a pinned value not in your text, a risky tool made
 * free) is put back, and `why` says so.
 */
export function reviewJobCard(
  proposal: JobCardBody,
  request: JobSuggestRequest,
): { body: JobCardBody; why: string[] } {
  return jobRule('job.review', { proposal, ...request });
}

/**
 * The card's YAML, as the owner reads and edits it. `names` gives the
 * owner's name for each device that counts on its own (store id to name),
 * which the text uses in place of the id.
 */
export function jobCardText(body: JobCardBody, target?: string, names?: Record<string, string>): string {
  const request: Record<string, unknown> = { body };
  if (target !== undefined) request.target = target;
  if (names !== undefined) request.names = names;
  return jobRule<{ text: string }>('job.toText', request).text;
}

/**
 * A card body read back from its YAML.
 *
 * @throws Error the text is not a card; the message names the line.
 */
export function jobCardFromText(text: string): {
  body: JobCardBody;
  target?: string;
  names?: Record<string, string>;
} {
  return jobRule('job.fromText', { text });
}

/**
 * The card's screen, as plain text: what is free, limited and ask-first,
 * where it is counted, whether the fence is on, and a warning when the
 * owner's key is not locked.
 */
export function showJobCard(opts: {
  body: JobCardBody;
  agentDid: string;
  labels?: Record<string, string>;
  fence?: 'on' | 'off';
  keyLocked?: boolean;
  names?: Record<string, string>;
}): string {
  return jobRule<{ text: string }>('job.show', {
    body: opts.body,
    agentDid: opts.agentDid,
    labels: opts.labels ?? {},
    fence: opts.fence ?? 'off',
    keyLocked: opts.keyLocked ?? false,
    ...(opts.names === undefined ? {} : { names: opts.names }),
  }).text;
}

/** A warning when a value has look-alike characters, mixed scripts or a look-alike domain, else null. */
export function jobLookAlike(text: string): string | null {
  return jobRule<{ warning: string | null }>('job.lookAlike', { text }).warning;
}

/**
 * The intent the owner signs for a card body, and its window. The core
 * numbers the lines and sorts the actions, so one body gives one card.
 */
export function jobCardIntent(opts: {
  body: JobCardBody;
  cardId: string;
  storeId: string;
  now: string;
  ownerDid: string;
  agentDid: string;
  target: string;
  /** The owner's ML-DSA public key (Multikey): the card names it, and the owner signs with both keys. */
  mldsaPublicKey?: string;
}): { intent: Record<string, unknown>; validFrom: string; validUntil: string; validSeconds: number } {
  return jobRule('job.issue', {
    body: opts.body,
    cardId: opts.cardId,
    storeId: opts.storeId,
    nowIso: opts.now,
    ownerDid: opts.ownerDid,
    agentDid: opts.agentDid,
    target: opts.target,
    ...(opts.mldsaPublicKey === undefined ? {} : { mldsaPublicKey: opts.mldsaPublicKey }),
  });
}

/**
 * Sign a job card for `agent` with `owner` (an `AgentIdentity` or a
 * `Signer` holding the owner's key, never the agent's). `agent` is the agent
 * itself or its line, whose post-quantum key the card then names, or its DID
 * alone. The card is a root
 * grant: never sign one under a grant you hold. When the owner holds an
 * ML-DSA key, the card names it and carries two signatures, Ed25519 and
 * ML-DSA.
 *
 * @throws Error the body is not a card the core reads.
 */
export async function issueJobCard(
  owner: AgentIdentity | Signer,
  agent: string | { did: string; agentLine: string },
  body: JobCardBody,
  opts: { storeId: string; target: string; cardId?: string; now?: Date },
): Promise<VouchCredential> {
  const ownerDid = 'getDid' in owner ? owner.getDid() : owner.did;
  const signer: Signer = 'signer' in owner ? owner.signer : owner;
  const mldsaPublicKey = signer.hasMLDSAKey() ? signer.publicKeyMLDSAMultikey() : undefined;
  const moment = opts.now ?? new Date();
  const whom = delegateeMembers(agent);
  const issued = jobCardIntent({
    body,
    cardId: opts.cardId ?? newJobIds().cardId,
    storeId: opts.storeId,
    now: jobTime(moment),
    ownerDid,
    agentDid: whom.delegatee,
    target: opts.target,
    mldsaPublicKey,
  });
  const grant = {
    intent: { ...issued.intent, ...whom } as unknown as Intent,
    validSeconds: issued.validSeconds,
    validFrom: new Date(issued.validFrom),
  };
  if (mldsaPublicKey === undefined) return owner.sign(grant);
  // Ed25519 and ML-DSA (of the key's own level) only, whatever other keys the owner holds.
  return signer.signPostQuantum({ ...grant, postQuantumSuites: [mldsaSuiteOfPublic(signer.publicKeyMLDSA())] });
}

/**
 * `doc` (a yes or a stop for `card`) signed by `owner` (an `AgentIdentity` or
 * a `Signer`), its proofs made at `doc.validFrom`: Ed25519 alone, or Ed25519
 * then ML-DSA when the card names the owner's ML-DSA key.
 */
async function ownerSigned(
  owner: AgentIdentity | Signer,
  card: unknown,
  doc: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const signer: Signer = 'signer' in owner ? owner.signer : owner;
  if (jobOf(card)?.mldsaPublicKey !== undefined) {
    if (!signer.hasMLDSAKey()) {
      throw new Error("the job card names the owner's ML-DSA key, and this identity holds none");
    }
    return signer.attachProofSet(doc, {
      created: new Date(String(doc.validFrom)),
      suites: [mldsaSuiteOfPublic(signer.publicKeyMLDSA())],
    });
  }
  const { proof, signingInput } = prepareProof(doc, {
    verificationMethod: signer.verificationMethodId(),
    created: new Date(String(doc.validFrom)),
  });
  return { ...doc, proof: attachSignature(proof, await signer.signBytes(signingInput)) };
}

/**
 * Sign the owner's yes to one request a job counter filed, with `owner` (an
 * `AgentIdentity` or a `Signer` holding the card owner's key). A yes to a
 * request a device filed on its own names that device's store, so only it may
 * spend it, and lasts until the card ends by default; any other yes lasts 300
 * seconds by default and at most 900. It is checked before it comes back.
 *
 * @throws Error `owner` is not the card's owner, or the request is not one the core takes.
 */
export async function signJobApproval(
  owner: AgentIdentity | Signer,
  card: VouchCredential | Record<string, unknown>,
  request: JobRequest | Record<string, unknown>,
  seconds?: number,
): Promise<Record<string, unknown>> {
  const now = jobTime();
  const asked: Record<string, unknown> = { card, request, now };
  if (seconds !== undefined) asked.seconds = seconds;
  const { approval } = jobRule<{ approval: Record<string, unknown> }>('approval.build', asked);
  const signed = await ownerSigned(owner, card, approval);
  jobRule('approval.verify', { approval: signed, card, request, now });
  return signed;
}

/**
 * Sign the owner's stop of a card: a file every counter of that card honours
 * (`store.stop(stop, card)`), for the card's whole window. It stops that card
 * and no other. It is checked before it comes back.
 *
 * @throws Error `owner` is not the card's owner.
 */
export async function signJobStop(
  owner: AgentIdentity | Signer,
  card: VouchCredential | Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const { stop } = jobRule<{ stop: Record<string, unknown> }>('job.stopBuild', { card });
  const signed = await ownerSigned(owner, card, stop);
  jobRule('job.stopVerify', { stop: signed, card, now: String(stop.validFrom) });
  return signed;
}

/**
 * Sign the owner's word pausing agent `did` under `card`, with every helper
 * it made, or, with `resume: true`, letting pause `pause` go on. Send it to
 * the vitals service the card counts at (`POST /pause` or `POST /resume`).
 * A new pause gets a new random id (`pz_...`) unless `pause` names one. The
 * word lasts `seconds` (default 300, at most 900), names one agent, one card
 * and one pause id, and is checked before it comes back.
 *
 * @example
 * const word = await signJobPause(owner, card, helperDid);
 * const goOn = await signJobPause(owner, card, helperDid, { pause: 'pz_...', resume: true });
 *
 * @throws Error `owner` is not the card's owner, `resume` names no pause, or a value is not one the core takes.
 */
export async function signJobPause(
  owner: AgentIdentity | Signer,
  card: VouchCredential | Record<string, unknown>,
  did: string,
  opts: { pause?: string; resume?: boolean; seconds?: number } = {},
): Promise<Record<string, unknown>> {
  if (opts.resume && opts.pause === undefined) {
    throw new Error('name the pause to let go on: signJobPause(owner, card, did, { pause, resume: true })');
  }
  const pause = opts.pause ?? jobRule<{ pause: string }>('job.pauseNew').pause;
  const now = jobTime();
  const asked: Record<string, unknown> = { card, did, pause, decision: opts.resume ? 'resume' : 'pause', now };
  if (opts.seconds !== undefined) asked.seconds = opts.seconds;
  const { word } = jobRule<{ word: Record<string, unknown> }>('job.pauseBuild', asked);
  const signed = await ownerSigned(owner, card, word);
  const counted = (jobOf(card)?.countedAt ?? {}) as { store?: string; vitals?: string };
  jobRule('job.pauseVerify', { word: signed, card, storeId: counted.store ?? counted.vitals, now: String(word.validFrom) });
  return signed;
}

/** `policy.job` of a grant, when it is a card, else null. */
export function jobOf(grant: unknown): Record<string, unknown> | null {
  const subject = (grant as { credentialSubject?: { intent?: { policy?: { job?: unknown } } } } | null)
    ?.credentialSubject;
  const job = subject?.intent?.policy?.job;
  return job && typeof job === 'object' && !Array.isArray(job) ? (job as Record<string, unknown>) : null;
}

/**
 * The resource a call under a card signs: `job:<card id>/sha256:<hex>`, the
 * hex being SHA-256 of the JCS of the call's arguments.
 *
 * @throws Error the arguments hold the reserved name `credential`, or a
 *   number JSON cannot carry exactly.
 */
export function jobCallResource(cardId: string, args: Record<string, unknown>): string {
  return jobRule<{ resource: string }>('job.callResource', { cardId, arguments: args }).resource;
}

/**
 * What a call signed under a job card acts on: `job:<card id>/sha256:<hash of
 * its arguments>`, whatever `resource` or a server's template says. Undefined
 * when `parent` is not a job card or a grant under one. When the whole chain
 * is at hand, the core's job step runs first, so a call the card does not
 * allow is never signed. Mirrors `card_resource` in vouch/autosign.py.
 *
 * @throws Error the call is off the card, or its arguments cannot be hashed.
 * @internal
 */
export function cardResource(parent: unknown, action: string, target: string, args: Record<string, unknown>): string | undefined {
  const cardId = cardIdOf(parent);
  if (cardId === undefined) return undefined;
  const resource = jobCallResource(cardId, args);
  const chain: unknown[] = Array.isArray(parent) ? parent : [parent];
  if (jobOf(chain[0]) === null) return resource;
  const check = checkJobCall({
    credential: {
      issuer: 'did:example:signer',
      credentialSubject: {
        intent: { action, target, resource },
        delegationChain: chain.map((grant) => ({ parentCredential: grant })),
      },
    },
    call: { action, target, resource, arguments: args },
    storeId: null,
  });
  if (check.kind === 'refused') {
    const refusal = (check.refusal ?? {}) as { reason?: string; detail?: string };
    throw new Error(`${refusal.reason}: ${refusal.detail}`);
  }
  return resource;
}

/**
 * What goes with a call under a job card that a vitals service counts: the
 * agent's job pass and its proof for this `credential`, as the guard's `Call`
 * takes them. Empty for any other call, and for a signer with no heartbeats.
 *
 * @internal
 */
export async function sessionPasses(
  signer: unknown,
  credential: VouchCredential,
): Promise<{ livePass?: Record<string, unknown>; sessionProof?: Record<string, unknown> }> {
  const agent = signer as Partial<Pick<AgentIdentity, 'jobPass' | 'sessionProof'>>;
  if (typeof agent.jobPass !== 'function' || typeof agent.sessionProof !== 'function') return {};
  if (jobPassContext(credential as unknown as Record<string, unknown>) === null) return {};
  const livePass = await agent.jobPass();
  const sessionProof = agent.sessionProof(credential as unknown as Record<string, unknown>);
  return { ...(livePass ? { livePass } : {}), ...(sessionProof ? { sessionProof } : {}) };
}

/**
 * What the guard's session step needs of a call under a card counted at a
 * vitals service: `{vitals, cardDigest, cardUntil}`, or null for any other call.
 *
 * @example
 * ```ts
 * import { jobPassContext } from '@vouch-protocol-official/sdk';
 *
 * console.log(jobPassContext({ type: ['VerifiableCredential'] })); // null
 * ```
 */
export function jobPassContext(credential: Record<string, unknown>): Record<string, unknown> | null {
  return jobRule<{ job: Record<string, unknown> | null }>('job.passContext', { credential }).job;
}

/** What {@link jobVitalsKeys} answers. */
export interface JobVitalsKeys {
  /** The vitals service the card is counted at, or null for a card counted elsewhere. */
  vitals?: string | null;
  /** Its post-quantum keys, as Multikeys, or null when nobody named any. */
  keys?: { mldsa?: string; slhdsa128?: string } | null;
  /** The card's owner, when one of the keys comes from the card alone. Null when you gave them all. */
  namedBy?: string | null;
  /** `job_vitals_key_mismatch`: the card names another key than the one you gave. Refuse the call. */
  problem?: string;
}

/**
 * The post-quantum keys of the vitals service that `card` is counted at.
 *
 * Give it a job card that you have verified. A key you give stands first. A key
 * the card names counts only when its owner signed the card with an ML-DSA key
 * you already had (`ownerMldsaPublicKey`). Take no key for the service from
 * anywhere else: not from a pass, not from its own answers.
 *
 * @example
 * ```ts
 * import { jobVitalsKeys } from '@vouch-protocol-official/sdk';
 *
 * function vitalsKey(card: Record<string, unknown>, ownerKey: string): string | undefined {
 *   const found = jobVitalsKeys(card, { ownerMldsaPublicKey: ownerKey });
 *   if (found.problem) throw new Error(found.problem);
 *   return found.keys?.mldsa;
 * }
 * ```
 */
export function jobVitalsKeys(
  card: Record<string, unknown>,
  options: { ownerMldsaPublicKey?: string; given?: { mldsa?: string; slhdsa128?: string } } = {},
): JobVitalsKeys {
  const { ownerMldsaPublicKey = null, given = null } = options;
  return jobRule<JobVitalsKeys>('job.vitalsKeys', { card, ownerMldsaPublicKey, given });
}

function seedHex(seed: Uint8Array): string {
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new TypeError('the session seed must be 32 bytes');
  return Buffer.from(seed).toString('hex');
}

/** How a session proof is signed. */
export interface SessionProofOptions {
  /** The session's own ML-DSA key pair, which makes the second signature (`generateMLDSAKeyPair()`). */
  mldsaKey?: { publicKey: Uint8Array; secretKey: Uint8Array };
  /** `false` signs with the Ed25519 session key alone, for a guard on an older version. */
  postQuantum?: boolean;
}

/**
 * The session proof of `call`, the signed call credential, by the session keys:
 * the Ed25519 key with this 32-byte seed, and the ML-DSA key in `options`. It
 * is made at `created` (a protocol time) and is a list of two proofs, or the
 * Ed25519 proof alone with `postQuantum: false`. It
 * travels beside the call: as `_meta["com.vouch-protocol/session-proof"]` in
 * MCP and as the `Vouch-Session-Proof` header in HTTP.
 *
 * @throws Error two signatures are asked for, and `mldsaKey` was not given.
 *
 * @example
 * ```ts
 * import { randomBytes } from 'node:crypto';
 * import { AgentIdentity, generateMLDSAKeyPair, sessionProof, SESSION_PROOF_META_KEY } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const signedCall = await agent.sign({ action: 'read_file', target: 'acme-dev', resource: 'notes.txt' });
 * const seed = new Uint8Array(randomBytes(32));
 * const mldsaKey = generateMLDSAKeyPair();
 * const meta = { [SESSION_PROOF_META_KEY]: sessionProof(signedCall, seed, undefined, { mldsaKey }) };
 * ```
 */
export function sessionProof(
  call: Record<string, unknown>,
  seed: Uint8Array,
  created: string = jobTime(),
  options: SessionProofOptions = {},
): Record<string, unknown> {
  const both = signsPostQuantum(options.postQuantum);
  const key = options.mldsaKey;
  if (both && key === undefined) {
    throw new Error(
      "a session proof has two signatures: give mldsaKey, the session's ML-DSA key pair " +
        '(generateMLDSAKeyPair()), or postQuantum: false to sign with the Ed25519 key alone',
    );
  }
  return jobRule<{ sessionProof: Record<string, unknown> }>('job.sessionProofBuild', {
    call,
    sessionSeed: seedHex(seed),
    created,
    ...(both && key !== undefined
      ? {
          mldsaSecretKey: Buffer.from(key.secretKey).toString('base64'),
          mldsaPublicKey: Buffer.from(key.publicKey).toString('base64'),
        }
      : { postQuantum: false }),
  }).sessionProof;
}

/**
 * The session key (an Ed25519 Multikey) of a 32-byte session seed. The
 * vitals service names it in each job pass it signs for the agent.
 *
 * @example
 * ```ts
 * import { randomBytes } from 'node:crypto';
 * import { sessionKeyOf } from '@vouch-protocol-official/sdk';
 *
 * const sessionKey = sessionKeyOf(new Uint8Array(randomBytes(32))); // "z6Mk..."
 * ```
 */
export function sessionKeyOf(seed: Uint8Array): string {
  return jobRule<{ sessionKey: string }>('job.sessionProofBuild', {
    call: {},
    sessionSeed: seedHex(seed),
    created: '1970-01-01T00:00:00Z',
    postQuantum: false,
  }).sessionKey;
}

/**
 * Why `proof` is not the session keys' proof of `call` at `now`, or null when
 * it holds. Both signatures are asked for: `sessionMldsaKey` is the ML-DSA key
 * the verified job pass names. `requirePostQuantum: false` checks the Ed25519
 * signature alone.
 *
 * @example
 * ```ts
 * import { randomBytes } from 'node:crypto';
 * import { AgentIdentity, encodeMLDSAPublic, generateMLDSAKeyPair, sessionKeyOf, sessionProof, sessionProofProblem } from '@vouch-protocol-official/sdk';
 *
 * const agent = await AgentIdentity.create(undefined, { persist: false });
 * const signedCall = await agent.sign({ action: 'read_file', target: 'acme-dev', resource: 'notes.txt' });
 * const seed = new Uint8Array(randomBytes(32));
 * const mldsaKey = generateMLDSAKeyPair();
 * const proof = sessionProof(signedCall, seed, undefined, { mldsaKey });
 * const sessionMldsaKey = encodeMLDSAPublic(mldsaKey.publicKey);
 * console.log(sessionProofProblem(proof, signedCall, sessionKeyOf(seed), undefined, { sessionMldsaKey })); // null
 * ```
 */
export function sessionProofProblem(
  proof: unknown,
  call: Record<string, unknown>,
  sessionKey: string,
  now: string = jobTime(),
  options: { sessionMldsaKey?: string; requirePostQuantum?: boolean } = {},
): string | null {
  return jobRule<{ problem: string | null }>('job.sessionProofVerify', {
    sessionProof: proof,
    call,
    sessionKey,
    now,
    sessionMldsaKey: options.sessionMldsaKey ?? null,
    requirePostQuantum: requiresPostQuantum(options.requirePostQuantum),
  }).problem;
}

/** What an owner's approval approves: SHA-256 of the JCS of `{action, target, resource}`. */
export function jobCallDigest(action: string, target: string, resource: string): string {
  return jobRule<{ callDigest: string }>('job.callDigest', { action, target, resource }).callDigest;
}

/**
 * The guard's job step for a verified credential: what the call needs from
 * the counter (`free`, `limited`, `ask`), `not_a_job`, or `refused` with the
 * reason.
 */
export function checkJobCall(opts: {
  credential: VouchCredential | Record<string, unknown>;
  call: { action: string; target: string; resource: string; arguments: Record<string, unknown> };
  storeId: string | null;
}): JobCheck {
  return jobRule<JobCheck>('job.check', { credential: opts.credential, call: opts.call, storeId: opts.storeId });
}

/** The decision, and its words, from the job step and the counter's answer. */
export function jobAnswer(check: JobCheck, taken: JobTaken | null): JobDecision {
  return jobRule<JobDecision>('job.answer', { check, taken });
}

/**
 * The family a counter has seen, as a tree: each member's depth and its
 * number of helpers. `note` is set when the helper count has doubled since
 * `last`, at most once in ten minutes (`lastAt` and `now` in seconds).
 */
export function jobFamily(
  members: { did: string; parent?: string | null }[],
  opts?: { last?: number; lastAt?: number; now?: number },
): {
  members: { did: string; parent: string | null; depth: number; helpers: number }[];
  count: number;
  helpers: number;
  depth: number;
  note: string | null;
} {
  return jobRule('job.family', { members, ...(opts ?? {}) });
}

/** The store a check is counted at: a device's own store, else the card's hub. */
function countingStore(check: JobCheck): unknown {
  return check.countStore ?? check.cardStore;
}

/** What a guard needs from a job counter. `storeId` is the id a card's `countedAt.store` names. */
export interface JobStore {
  readonly storeId: string;
  /**
   * Take what one limited or ask-first call needs, in one step, at `now` (a
   * protocol time; default: the clock). An owner's approval counts only when
   * it checks out at that time.
   */
  take(check: JobCheck, args: Record<string, unknown>, now?: string): JobTaken;
  /** For a free call: allowed, or stopped. */
  free(check: JobCheck): JobTaken;
  /**
   * Stop every card counted here, free lines too. With `stop`, the owner's
   * signed stop file, the store stops that one card, when the file checks out
   * against `card` at `now` and the card is counted here: how a stop reaches
   * a device that counts on its own. A stop someone signed for a card of
   * their own stops only that card.
   */
  stop(stop?: Record<string, unknown>, card?: VouchCredential | Record<string, unknown>, now?: string): void;
  /** The counts, the requests and the family. */
  read(): JobStoreState;
  /** Keep the owner's approval of request `n`, once the core has checked it. */
  approve(n: number, approval: Record<string, unknown>, card: VouchCredential | Record<string, unknown>, now?: string): void;
}

/** One request a full or ask-first line filed for the owner. */
export interface JobRequest {
  n: number;
  requestId: string;
  kind: 'ask' | 'full';
  lineId: unknown;
  callDigest: string;
  cardDigest: unknown;
  cardId: unknown;
  action: unknown;
  target: unknown;
  arguments: Record<string, unknown>;
  caller: unknown;
  title: unknown;
  approved?: boolean;
  used?: boolean;
}

/** What a counter holds. */
export interface JobStoreState {
  storeId: string;
  stopped: boolean;
  /** The digests of the cards a signed stop ended here, when there are any. */
  stoppedCards?: string[];
  lines: { keyHex: string; n: number; total: number; values: number }[];
  requests: JobRequest[];
  members: { did: string; parent?: string | null }[];
}

interface Line {
  n: number;
  total: number;
  values: Set<string>;
}

/**
 * The job counter in this process. Each take is one synchronous step around
 * the core's `job.takeStep`, which makes every decision (the counts, which
 * request a call waits on, and whether an owner's approval still checks
 * out), so it decides exactly as every other language's counter does. This
 * class only keeps what the core says to keep.
 *
 * @example
 * ```ts
 * import { MemoryJobStore } from '@vouch-protocol-official/sdk';
 *
 * const store = new MemoryJobStore();
 * console.log(store.read().stopped); // false
 * store.stop();
 * console.log(store.read().stopped); // true
 * ```
 */
export class MemoryJobStore implements JobStore {
  readonly storeId: string;
  private readonly lines = new Map<string, Line>();
  private readonly creds = new Set<string>();
  private readonly requests: JobRequest[] = [];
  private readonly calls = new Map<string, number>();
  private readonly approvals = new Map<string, Record<string, unknown>>();
  private readonly used = new Set<string>();
  private readonly members = new Map<string, { did: string; parent?: string | null }>();
  private stopped = false;
  /** The cards a signed stop ended here, by card digest. */
  private readonly stoppedCards = new Set<string>();
  /**
   * This start's own text. A store in memory forgets everything when the
   * process ends (its counts, its stops and the yeses it used), so the boot
   * text goes into the id of every request filed at a device on its own: a
   * yes signed before a restart names an id that no longer exists, and is no
   * yes. Apply the owner's stop files again when the process starts.
   */
  readonly boot: string;

  /**
   * @param storeId the id a card's `countedAt.store` names; default: a new one.
   * @param boot this start's own text; default: a new random one. Give `''`
   *   only when what this store holds is kept across restarts some other way.
   */
  constructor(storeId?: string, boot?: string) {
    this.storeId = storeId ?? newJobIds().storeId;
    this.boot = boot ?? newJobIds().cardId;
  }

  /** True when calls under the card of `check` may not run here. */
  private stoppedFor(check: Record<string, unknown> | JobRequest): boolean {
    const digest = (check as { cardDigest?: unknown }).cardDigest;
    return this.stopped || (typeof digest === 'string' && this.stoppedCards.has(digest));
  }

  /** The open request kept under a request key, and its approval. */
  private open(key: string): { request: JobRequest | null; approval: Record<string, unknown> | null } {
    const n = this.calls.get(key);
    if (n === undefined) return { request: null, approval: null };
    const request = this.requests[n - 1];
    if (this.used.has(request.requestId)) return { request: null, approval: null };
    return { request, approval: this.approvals.get(request.requestId) ?? null };
  }

  private recordMembers(check: JobCheck): void {
    for (const member of (check.family as { did?: unknown; parent?: unknown }[]) ?? []) {
      if (typeof member.did === 'string' && !this.members.has(member.did)) {
        this.members.set(member.did, { ...(member as { did: string; parent?: string | null }) });
      }
    }
  }

  take(check: JobCheck, args: Record<string, unknown>, now?: string): JobTaken {
    if (countingStore(check) !== this.storeId) return { answer: 'wrong_store' };
    const takes = (check.takes as { keyHex: string; valueDigest?: string }[]) ?? [];
    const key = String(check.requestKey);
    const stored: Record<string, Record<string, unknown>> = {};
    for (const t of takes) {
      const line = this.lines.get(t.keyHex) ?? { n: 0, total: 0, values: new Set<string>() };
      const entry: Record<string, unknown> = { n: line.n, total: line.total };
      if (t.valueDigest !== undefined && t.valueDigest !== null) entry.valueSeen = line.values.has(t.valueDigest);
      stored[t.keyHex] = entry;
    }
    const { request, approval } = this.open(key);
    const step = jobRule<{
      answer: string;
      full?: unknown;
      writes: { keyHex: string; n: number; total: number; value?: string | null }[];
      useApproval?: string;
      request?: number;
      newRequest?: Omit<JobRequest, 'n' | 'requestId'>;
    }>('job.takeStep', {
      check,
      arguments: args,
      stored,
      credentialSeen: this.creds.has(String(check.credentialKey)),
      request,
      approval,
      stopped: this.stoppedFor(check),
      now: now ?? jobTime(),
    });
    const out: JobTaken = { answer: step.answer };
    if (step.full !== undefined) out.full = step.full;
    if (step.answer === 'allowed') {
      if (step.useApproval !== undefined && step.useApproval !== null) {
        this.used.add(step.useApproval);
        this.calls.delete(key);
        out.usedApproval = step.useApproval;
      }
      for (const write of step.writes) {
        let line = this.lines.get(write.keyHex);
        if (line === undefined) {
          line = { n: 0, total: 0, values: new Set<string>() };
          this.lines.set(write.keyHex, line);
        }
        line.n = write.n;
        line.total = write.total;
        if (write.value !== undefined && write.value !== null) line.values.add(write.value);
      }
      this.creds.add(String(check.credentialKey));
    } else if (step.newRequest !== undefined) {
      const n = this.requests.length + 1;
      const made = step.newRequest as Record<string, unknown>;
      // At a device on its own the id comes from the request itself.
      const requestId =
        typeof made.store === 'string'
          ? jobRule<{ requestId: string }>('job.requestId', {
              cardDigest: made.cardDigest,
              store: made.store,
              requestKey: key,
              n,
              boot: this.boot,
            }).requestId
          : newJobIds().cardId;
      this.requests.push({ ...step.newRequest, n, requestId } as JobRequest);
      this.calls.set(key, n);
      out.request = n;
    } else if (step.request !== undefined) {
      out.request = step.request;
    }
    this.recordMembers(check);
    return out;
  }

  free(check: JobCheck): JobTaken {
    if (countingStore(check) !== this.storeId) return { answer: 'wrong_store' };
    if (this.stoppedFor(check)) return { answer: 'stopped' };
    this.recordMembers(check);
    return { answer: 'allowed' };
  }

  stop(stop?: Record<string, unknown>, card?: VouchCredential | Record<string, unknown>, now?: string): void {
    if (stop !== undefined) {
      // A signed stop ends the card it was signed for, and no other.
      const { cardDigest } = jobRule<{ cardDigest: string }>('job.stopVerify', {
        stop,
        card: card ?? {},
        storeId: this.storeId,
        now: now ?? jobTime(),
      });
      this.stoppedCards.add(cardDigest);
      return;
    }
    this.stopped = true;
  }

  read(): JobStoreState {
    const out: JobStoreState = {
      storeId: this.storeId,
      stopped: this.stopped,
      lines: [...this.lines.entries()]
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([keyHex, v]) => ({ keyHex, n: v.n, total: v.total, values: v.values.size })),
      requests: this.requests.map((r) => ({
        ...r,
        approved: this.approvals.has(r.requestId),
        used: this.used.has(r.requestId),
      })),
      members: [...this.members.keys()].sort().map((did) => this.members.get(did)!),
    };
    if (this.stoppedCards.size > 0) out.stoppedCards = [...this.stoppedCards].sort();
    return out;
  }

  approve(n: number, approval: Record<string, unknown>, card: VouchCredential | Record<string, unknown>, now?: string): void {
    if (!Number.isInteger(n) || n < 1 || n > this.requests.length) throw new Error(`there is no request ${n}`);
    const request = this.requests[n - 1];
    if (this.stoppedFor(request)) throw new Error('this job was stopped, so nothing can be approved');
    const when = now ?? jobTime();
    jobRule('approval.verify', { approval, card, request, now: when });
    if (this.used.has(request.requestId)) throw new Error(`request ${n} was approved and used already`);
    const kept = this.approvals.get(request.requestId);
    if (kept !== undefined) {
      let stillGood = true;
      try {
        jobRule('approval.verify', { approval: kept, card, request, now: when });
      } catch {
        stillGood = false; // it ran out: the new yes takes its place
      }
      if (stillGood) throw new Error(`request ${n} is approved already`);
    }
    this.approvals.set(request.requestId, { ...approval });
  }
}
