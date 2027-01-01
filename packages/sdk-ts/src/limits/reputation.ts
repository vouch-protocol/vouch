/**
 * Reputation (new in 6.0.0), as `vouch.profiles.reputation` does it
 * in Python. {@link ReputationLedger} collects receipts that others signed
 * about an agent and works out the same score everyone else would from them.
 * {@link ReputationEngine} keeps a simple score of your own in a limit store:
 * it goes up with success and down with failure. The rules, and every reason,
 * are the Rust core's. An error is a refusal.
 */

import { proofCall } from '../proof-rules';
import { exactJsonText } from '../jcs';
import { unb64 } from '../core';
import { checkMembers, signRecord, type RecordChecking, type RecordSigning } from '../record-proofs';
import type { Signer } from '../signer';
import { BudgetPublicKey, publicKeyMember } from './budgets';
import {
  LimitAnswer,
  LimitRefusedError,
  LimitStore,
  allowedOrThrow,
  limitStoreOrDefault,
  limitsCall,
  protocolNow,
  runLimit,
} from './store';

type Json = Record<string, unknown>;
type Time = Date | string;
/** A signed record, or its JSON text. */
export type SignedRecord = Json | string;

/** A signed record as text, so no number changes on the way. */
function recordText(record: SignedRecord): string {
  return typeof record === 'string' ? record : exactJsonText(record);
}

// ---------------------------------------------------------------------------
// The kept score
// ---------------------------------------------------------------------------

/** An agent's kept score. */
export interface ReputationScore {
  did: string;
  score: number;
  totalActions: number;
  successRate: number;
  /** Seconds since 1970, or null before the first action. */
  lastActionAt: number | null;
  /** Whether it faded since the last action. */
  decayApplied: boolean;
  /** `exceptional`, `trusted`, `neutral`, `cautionary` or `untrusted`. */
  tier: string;
}

/** Changes to the scoring. The defaults are the reference's. */
export interface ReputationConfig {
  baseScore?: number;
  maxScore?: number;
  minScore?: number;
  successReward?: number;
  failurePenalty?: number;
  decayRate?: number;
  decayThresholdDays?: number;
  defaultScore?: number;
}

/**
 * Keeps one score for each agent. Every method throws a
 * {@link LimitRefusedError} when the store cannot answer, never a middle
 * score.
 *
 * @example
 * ```ts
 * import { MemoryLimitStore, ReputationEngine } from '@vouch-protocol-official/sdk';
 *
 * const engine = new ReputationEngine(new MemoryLimitStore());
 * console.log((await engine.recordSuccess('did:web:agent.example')).score); // 51
 * console.log((await engine.recordFailure('did:web:agent.example')).score); // 49
 * ```
 */
export class ReputationEngine {
  private readonly store: LimitStore;

  constructor(
    store?: LimitStore | null,
    private readonly config?: ReputationConfig
  ) {
    this.store = limitStoreOrDefault(store);
  }

  private async change(op: string, did: string, amount?: number): Promise<ReputationScore> {
    const answer = allowedOrThrow(
      await runLimit(this.store, {
        fn: 'reputation.standing',
        op,
        did,
        now: protocolNow(),
        amount,
        config: this.config,
      })
    );
    const numbers = answer.numbers as unknown as Omit<ReputationScore, 'did' | 'tier'>;
    return { did, ...numbers, tier: answer.tier as string };
  }

  recordSuccess(did: string): Promise<ReputationScore> {
    return this.change('success', did);
  }

  recordFailure(did: string): Promise<ReputationScore> {
    return this.change('failure', did);
  }

  slash(did: string, amount: number): Promise<ReputationScore> {
    return this.change('slash', did, amount);
  }

  boost(did: string, amount: number): Promise<ReputationScore> {
    return this.change('boost', did, amount);
  }

  getScore(did: string): Promise<ReputationScore> {
    return this.change('read', did);
  }

  /** Put the score back to the base score. */
  reset(did: string): Promise<ReputationScore> {
    return this.change('reset', did);
  }
}

// ---------------------------------------------------------------------------
// Signed records
// ---------------------------------------------------------------------------

async function signed(issuer: Signer, name: string, options: Json & RecordSigning & { now?: Date }): Promise<Json> {
  const { now = new Date(), postQuantum, ...request } = options;
  const { credential } = limitsCall<{ credential: Json }>({
    ...request,
    fn: `reputation.${name}`,
    issuer: issuer.getDid(),
    now: protocolNow(now),
  });
  return signRecord(issuer, credential, { postQuantum, created: now });
}

interface ReceiptOptions extends RecordSigning {
  agent: string;
  interactionId: string;
  credentialId?: string;
  now?: Date;
}

export interface StateReceiptOptions extends ReceiptOptions {
  action: string;
  result: 'success' | 'failure';
  slaMet?: boolean;
}

export interface PenaltyReceiptOptions extends ReceiptOptions {
  penaltyKind: string;
  severity?: number;
  dimension?: string;
}

/**
 * A signed receipt for one interaction.
 *
 * @example
 * ```ts
 * import { buildStateReceipt, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bankId = await generateDidKeyIdentity();
 * const bank = Signer.fromKeypair(bankId);
 * const receipt = await buildStateReceipt(bank, {
 *   agent: 'did:example:agent',
 *   interactionId: 'order-1',
 *   action: 'pay',
 *   result: 'success',
 * });
 * console.log(receipt.proof);
 * ```
 */
export function buildStateReceipt(relyingParty: Signer, options: StateReceiptOptions): Promise<Json> {
  return signed(relyingParty, 'receipt', { ...options, kind: 'state' });
}

/**
 * A signed receipt for a penalty.
 *
 * @example
 * ```ts
 * import { buildPenaltyReceipt, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bankId = await generateDidKeyIdentity();
 * const bank = Signer.fromKeypair(bankId);
 * const penalty = await buildPenaltyReceipt(bank, {
 *   agent: 'did:example:agent',
 *   interactionId: 'order-2',
 *   penaltyKind: 'sla_breach',
 * });
 * console.log(penalty.proof);
 * ```
 */
export function buildPenaltyReceipt(authority: Signer, options: PenaltyReceiptOptions): Promise<Json> {
  return signed(authority, 'receipt', { ...options, kind: 'penalty' });
}

/**
 * A receipt's content digest: its canonical form without the proof.
 *
 * @example
 * ```ts
 * import { buildStateReceipt, receiptDigest, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bankId = await generateDidKeyIdentity();
 * const bank = Signer.fromKeypair(bankId);
 * const receipt = await buildStateReceipt(bank, {
 *   agent: 'did:example:agent',
 *   interactionId: 'order-1',
 *   action: 'pay',
 *   result: 'success',
 * });
 * console.log(receiptDigest(receipt));
 * ```
 */
export function receiptDigest(receipt: Json): string {
  const { digest } = proofCall<{ digest: string }>({ op: 'contentDigest', document: receipt });
  return `u${Buffer.from(unb64(digest)).toString('base64url')}`;
}

/**
 * A signed dispute of a receipt.
 *
 * @example
 * ```ts
 * import { buildDispute, buildStateReceipt, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bankId = await generateDidKeyIdentity();
 * const bank = Signer.fromKeypair(bankId);
 * const agentId = await generateDidKeyIdentity();
 * const agent = Signer.fromKeypair(agentId);
 * const receipt = await buildStateReceipt(bank, {
 *   agent: 'did:example:agent',
 *   interactionId: 'order-1',
 *   action: 'pay',
 *   result: 'success',
 * });
 * const dispute = await buildDispute(agent, receipt, 'I did not do this');
 * console.log(dispute.proof);
 * ```
 */
export function buildDispute(
  challenger: Signer,
  receipt: SignedRecord,
  reason: string,
  now?: Date,
  options: RecordSigning = {}
): Promise<Json> {
  return signed(challenger, 'dispute', { ...options, receipt: recordText(receipt), reason, now });
}

/**
 * An arbiter's signed answer to a dispute.
 *
 * @example
 * ```ts
 * import { buildDispute, buildDisputeResolution, buildStateReceipt, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bankId = await generateDidKeyIdentity();
 * const bank = Signer.fromKeypair(bankId);
 * const agentId = await generateDidKeyIdentity();
 * const agent = Signer.fromKeypair(agentId);
 * const arbiterId = await generateDidKeyIdentity();
 * const arbiter = Signer.fromKeypair(arbiterId);
 * const receipt = await buildStateReceipt(bank, {
 *   agent: 'did:example:agent',
 *   interactionId: 'order-1',
 *   action: 'pay',
 *   result: 'success',
 * });
 * const dispute = await buildDispute(agent, receipt, 'I did not do this');
 * const resolution = await buildDisputeResolution(arbiter, dispute, true, { rationale: 'no such order' });
 * console.log(resolution.proof);
 * ```
 */
export function buildDisputeResolution(
  arbiter: Signer,
  dispute: SignedRecord,
  upheld: boolean,
  options: RecordSigning & { rationale?: string; now?: Date } = {}
): Promise<Json> {
  return signed(arbiter, 'resolution', { ...options, dispute: recordText(dispute), upheld });
}

export interface ReputationCredentialOptions extends RecordSigning {
  agent: string;
  /** `{version, composite, dimensions}`. */
  score: Json;
  evidenceRoot?: string;
  receiptCount?: number;
  validSeconds?: number;
  credentialId?: string;
  now?: Date;
}

/**
 * A signed score at one moment.
 *
 * @example
 * ```ts
 * import { buildReputationCredential, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bankId = await generateDidKeyIdentity();
 * const bank = Signer.fromKeypair(bankId);
 * const snapshot = await buildReputationCredential(bank, {
 *   agent: 'did:example:agent',
 *   score: { version: '1', composite: 72, dimensions: {} },
 * });
 * console.log(snapshot.proof);
 * ```
 */
export function buildReputationCredential(issuer: Signer, options: ReputationCredentialOptions): Promise<Json> {
  return signed(issuer, 'snapshot', { ...options });
}

/** One thing a proof says about a score. */
export interface ScorePredicate {
  path: string;
  op: string;
  value: number;
}

export interface ReputationProofOptions extends RecordSigning {
  agent: string;
  /** `{composite, dimensions}`. */
  score: Json;
  predicates: ScorePredicate[];
  audience?: string;
  evidenceRoot?: string;
  validSeconds?: number;
  credentialId?: string;
  now?: Date;
}

/**
 * A signed proof that says whether each predicate holds, and never the score.
 *
 * @example
 * ```ts
 * import { buildReputationProof, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bankId = await generateDidKeyIdentity();
 * const bank = Signer.fromKeypair(bankId);
 * const proof = await buildReputationProof(bank, {
 *   agent: 'did:example:agent',
 *   score: { composite: 72, dimensions: {} },
 *   predicates: [{ path: 'composite', op: '>=', value: 50 }],
 * });
 * console.log(proof.proof);
 * ```
 */
export function buildReputationProof(issuer: Signer, options: ReputationProofOptions): Promise<Json> {
  return signed(issuer, 'proof', { ...options });
}

/**
 * Where an agent publishes its receipts.
 *
 * @example
 * ```ts
 * import { reputationPointer } from '@vouch-protocol-official/sdk';
 *
 * console.log(reputationPointer({ registry: 'https://registry.example' }));
 * ```
 */
export function reputationPointer(options: {
  registry: string;
  record?: string;
  subject?: string;
  evidenceRoot?: string;
}): Json {
  return limitsCall<{ pointer: Json }>({ ...options, fn: 'reputation.pointer' }).pointer;
}

/** What checking a record found. */
export interface RecordCheck {
  allowed: boolean;
  reasons: string[];
  /** The record's `credentialSubject`, only when allowed. */
  subject: Json | null;
  /** What a proof asserts. */
  assertions: unknown[] | null;
}

function verify(
  type: string,
  record: SignedRecord,
  publicKey: BudgetPublicKey,
  options: RecordChecking = {},
  more: Json = {}
): RecordCheck {
  const answer = limitsCall<LimitAnswer>({
    ...more,
    fn: 'reputation.verify',
    type,
    record: recordText(record),
    publicKey: publicKeyMember(publicKey),
    ...checkMembers(options),
  });
  return {
    allowed: answer.allowed === true,
    reasons: answer.reasons,
    subject: (answer.subject ?? null) as Json | null,
    assertions: (answer.assertions ?? null) as unknown[] | null,
  };
}

/**
 * Check that a receipt for one interaction was signed by the holder of `publicKey`.
 *
 * @example
 * ```ts
 * import { buildStateReceipt, verifyStateReceipt, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bankId = await generateDidKeyIdentity();
 * const bank = Signer.fromKeypair(bankId);
 * const receipt = await buildStateReceipt(bank, {
 *   agent: 'did:example:agent',
 *   interactionId: 'order-1',
 *   action: 'pay',
 *   result: 'success',
 * });
 * const publicKey = await bank.getPublicKeyMultikey();
 * const mldsaPublicKey = bank.publicKeyMLDSA();
 * console.log(verifyStateReceipt(receipt, publicKey, { mldsaPublicKey }).allowed); // true
 * ```
 */
export function verifyStateReceipt(
  receipt: SignedRecord,
  publicKey: BudgetPublicKey,
  options: RecordChecking = {}
): RecordCheck {
  return verify('state', receipt, publicKey, options);
}

/**
 * Check that a penalty receipt was signed by the holder of `publicKey`.
 *
 * @example
 * ```ts
 * import { buildPenaltyReceipt, verifyPenaltyReceipt, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bankId = await generateDidKeyIdentity();
 * const bank = Signer.fromKeypair(bankId);
 * const penalty = await buildPenaltyReceipt(bank, {
 *   agent: 'did:example:agent',
 *   interactionId: 'order-2',
 *   penaltyKind: 'sla_breach',
 * });
 * const publicKey = await bank.getPublicKeyMultikey();
 * const mldsaPublicKey = bank.publicKeyMLDSA();
 * console.log(verifyPenaltyReceipt(penalty, publicKey, { mldsaPublicKey }).allowed); // true
 * ```
 */
export function verifyPenaltyReceipt(
  receipt: SignedRecord,
  publicKey: BudgetPublicKey,
  options: RecordChecking = {}
): RecordCheck {
  return verify('penalty', receipt, publicKey, options);
}

/**
 * Check that a dispute was signed by the holder of `publicKey`.
 *
 * @example
 * ```ts
 * import { buildDispute, buildStateReceipt, verifyDispute, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bankId = await generateDidKeyIdentity();
 * const bank = Signer.fromKeypair(bankId);
 * const agentId = await generateDidKeyIdentity();
 * const agent = Signer.fromKeypair(agentId);
 * const receipt = await buildStateReceipt(bank, {
 *   agent: 'did:example:agent',
 *   interactionId: 'order-1',
 *   action: 'pay',
 *   result: 'success',
 * });
 * const dispute = await buildDispute(agent, receipt, 'I did not do this');
 * const publicKey = await agent.getPublicKeyMultikey();
 * console.log(verifyDispute(dispute, publicKey, { mldsaPublicKey: agent.publicKeyMLDSA() }).allowed); // true
 * ```
 */
export function verifyDispute(
  dispute: SignedRecord,
  publicKey: BudgetPublicKey,
  options: RecordChecking = {}
): RecordCheck {
  return verify('dispute', dispute, publicKey, options);
}

/**
 * Check that an arbiter's answer to a dispute was signed by the holder of `publicKey`.
 *
 * @example
 * ```ts
 * import { buildDispute, buildDisputeResolution, buildStateReceipt, verifyDisputeResolution, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bankId = await generateDidKeyIdentity();
 * const bank = Signer.fromKeypair(bankId);
 * const agentId = await generateDidKeyIdentity();
 * const agent = Signer.fromKeypair(agentId);
 * const arbiterId = await generateDidKeyIdentity();
 * const arbiter = Signer.fromKeypair(arbiterId);
 * const receipt = await buildStateReceipt(bank, {
 *   agent: 'did:example:agent',
 *   interactionId: 'order-1',
 *   action: 'pay',
 *   result: 'success',
 * });
 * const dispute = await buildDispute(agent, receipt, 'I did not do this');
 * const resolution = await buildDisputeResolution(arbiter, dispute, true, { rationale: 'no such order' });
 * const publicKey = await arbiter.getPublicKeyMultikey();
 * console.log(verifyDisputeResolution(resolution, publicKey, { mldsaPublicKey: arbiter.publicKeyMLDSA() }).allowed); // true
 * ```
 */
export function verifyDisputeResolution(
  resolution: SignedRecord,
  publicKey: BudgetPublicKey,
  options: RecordChecking = {}
): RecordCheck {
  return verify('resolution', resolution, publicKey, options);
}

/**
 * Check a signed score and its dates. `subject`, when given, must be the agent it is about.
 *
 * @example
 * ```ts
 * import { buildReputationCredential, verifyReputationCredential, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bankId = await generateDidKeyIdentity();
 * const bank = Signer.fromKeypair(bankId);
 * const snapshot = await buildReputationCredential(bank, {
 *   agent: 'did:example:agent',
 *   score: { version: '1', composite: 72, dimensions: {} },
 * });
 * const publicKey = await bank.getPublicKeyMultikey();
 * const mldsaPublicKey = bank.publicKeyMLDSA();
 * const check = verifyReputationCredential(snapshot, publicKey, { mldsaPublicKey, subject: 'did:example:agent' });
 * console.log(check.allowed); // true
 * ```
 */
export function verifyReputationCredential(
  credential: SignedRecord,
  publicKey: BudgetPublicKey,
  options: RecordChecking & { subject?: string; at?: Time } = {}
): RecordCheck {
  return verify('snapshot', credential, publicKey, options, { subject: options.subject, at: protocolNow(options.at) });
}

/**
 * Check a proof of a score. `require` is the predicates it must show.
 *
 * @example
 * ```ts
 * import { buildReputationProof, verifyReputationProof, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bankId = await generateDidKeyIdentity();
 * const bank = Signer.fromKeypair(bankId);
 * const proof = await buildReputationProof(bank, {
 *   agent: 'did:example:agent',
 *   score: { composite: 72, dimensions: {} },
 *   predicates: [{ path: 'composite', op: '>=', value: 50 }],
 * });
 * const publicKey = await bank.getPublicKeyMultikey();
 * const mldsaPublicKey = bank.publicKeyMLDSA();
 * const check = verifyReputationProof(proof, publicKey, { mldsaPublicKey, subject: 'did:example:agent' });
 * console.log(check.allowed, check.assertions);
 * ```
 */
export function verifyReputationProof(
  proof: SignedRecord,
  publicKey: BudgetPublicKey,
  options: RecordChecking & { subject?: string; require?: ScorePredicate[]; audience?: string; at?: Time } = {}
): RecordCheck {
  const { subject, require, audience } = options;
  return verify('proof', proof, publicKey, options, { subject, require, audience, at: protocolNow(options.at) });
}

// ---------------------------------------------------------------------------
// Deciding
// ---------------------------------------------------------------------------

/** How good a score must be: thresholds, or the default for a level of stakes. */
export type ReputationPolicy =
  | { minComposite?: number; minDimensions?: Record<string, number>; maxAgeSeconds?: number }
  | { stakes: string };

/**
 * The default policy for `high`, `medium` or `low` stakes. Another word is refused when used.
 *
 * @example
 * ```ts
 * import { evaluateReputation, policyForStakes } from '@vouch-protocol-official/sdk';
 *
 * const decision = evaluateReputation({ computed: { composite: 95 } }, policyForStakes('low'), {
 *   subject: 'did:example:agent',
 * });
 * console.log(decision.allowed, decision.reasons);
 * ```
 */
export function policyForStakes(level: string): ReputationPolicy {
  return { stakes: level };
}

/**
 * The score to judge: a signed score and its issuer's key, or one you worked
 * out yourself. Nothing signs `computed`, so never fill it from what someone
 * else sent.
 */
export type ReputationValue =
  | ({ snapshot: SignedRecord; publicKey: BudgetPublicKey } & RecordChecking)
  | { computed: { composite: number; dimensions?: Record<string, number> } };

export interface ReputationDecision {
  allowed: boolean;
  reasons: string[];
  composite: number | null;
  /** The dimensions that fell short. */
  below: unknown[];
}

/**
 * Whether a score is good enough for one subject.
 *
 * @example
 * ```ts
 * import { evaluateReputation } from '@vouch-protocol-official/sdk';
 *
 * const decision = evaluateReputation(
 *   { computed: { composite: 40 } },
 *   { minComposite: 60 },
 *   { subject: 'did:example:agent' },
 * );
 * console.log(decision.allowed, decision.reasons); // false, and why
 * ```
 */
export function evaluateReputation(
  value: ReputationValue,
  policy: ReputationPolicy,
  options: { subject: string; at?: Time }
): ReputationDecision {
  const request: Json = {
    fn: 'reputation.evaluate',
    subject: options.subject,
    at: protocolNow(options.at),
  };
  if ('stakes' in policy) request.stakes = policy.stakes;
  else request.policy = policy;
  if ('computed' in value) request.computedScore = value.computed;
  else {
    request.snapshot = recordText(value.snapshot);
    request.publicKey = publicKeyMember(value.publicKey);
    Object.assign(request, checkMembers(value));
  }
  const answer = limitsCall<LimitAnswer>(request);
  const numbers = (answer.numbers ?? {}) as { composite?: number | null; below?: unknown[] };
  return {
    allowed: answer.allowed === true,
    reasons: answer.reasons,
    composite: numbers.composite ?? null,
    below: numbers.below ?? [],
  };
}

// ---------------------------------------------------------------------------
// The ledger
// ---------------------------------------------------------------------------

interface HeldReceipt {
  text: string;
  issuer: string;
  digest: string;
  wholeDigest: string;
}

/** How receipts are weighed. The defaults are the reference's. */
export interface ScoreOptions {
  halfLifeDays?: number;
  baseline?: number;
  span?: number;
  typeWeights?: Record<string, number>;
  issuerWeights?: Record<string, number>;
}

/** How a ledger checks its receipts' second signature (new in 5.1.0 of Vouch Protocol). */
export interface LedgerOptions {
  /** An issuer's ML-DSA public key (raw bytes or a "u" Multikey), or null when you do not know it. */
  mldsaKeyOf?: (did: string) => Uint8Array | string | null | undefined;
  /** `false` takes receipts with one signature, made with 5.0.0 or older. */
  requirePostQuantum?: boolean;
}

/** What {@link ReputationLedger.score} gives. */
export interface LedgerScore {
  /** `{version, composite, dimensions, support, count}`. */
  score: Json;
  receiptCount: number;
  evidenceRoot: string | null;
  leftOut: { index: number; reason: string }[];
}

/** How many receipts a score counted: the leaves under its evidence root. */
function counted(score: LedgerScore): number {
  const count = score.receiptCount;
  if (!Number.isSafeInteger(count) || count < 0) throw new Error('the core gave no answer');
  return count;
}

function issuerOf(text: string): string | null {
  try {
    const issuer = (JSON.parse(text) as { issuer?: unknown }).issuer;
    const did = typeof issuer === 'object' && issuer !== null ? (issuer as { id?: unknown }).id : issuer;
    return typeof did === 'string' && did ? did : null;
  } catch {
    return null;
  }
}

/**
 * Verified receipts in memory, each counted once.
 *
 * @example
 * ```ts
 * import { ReputationLedger, buildStateReceipt, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bankId = await generateDidKeyIdentity();
 * const bank = Signer.fromKeypair(bankId);
 * const publicKey = await bank.getPublicKeyMultikey();
 * const mldsaPublicKey = bank.publicKeyMLDSA();
 * const ledger = new ReputationLedger((did) => (did === bank.getDid() ? publicKey : null), {}, {
 *   mldsaKeyOf: (did) => (did === bank.getDid() ? mldsaPublicKey : null),
 * });
 * const receipt = await buildStateReceipt(bank, {
 *   agent: 'did:example:agent',
 *   interactionId: 'order-1',
 *   action: 'pay',
 *   result: 'success',
 * });
 * console.log(ledger.append(receipt)); // true
 * console.log(ledger.append(receipt)); // false: already counted
 * console.log(ledger.score('did:example:agent').score);
 * ```
 */
export class ReputationLedger {
  private readonly receipts = new Map<string, HeldReceipt[]>();
  private readonly seen = new Set<string>();
  private readonly excludedIds = new Set<string>();
  private readonly excludedDigests = new Set<string>();
  private readonly excludedClaims = new Set<string>();

  /** `keyOf` gives an issuer's Ed25519 key, or null when you do not know it. `options.mldsaKeyOf` gives its ML-DSA key. */
  constructor(
    private readonly keyOf: (did: string) => BudgetPublicKey | null | undefined,
    private readonly weights: ScoreOptions = {},
    private readonly options: LedgerOptions = {}
  ) {}

  /** What the check of one issuer's receipt needs for its second signature. */
  private second(issuer: string | null): Json {
    const { mldsaKeyOf, requirePostQuantum } = this.options;
    const mldsaPublicKey = issuer === null ? undefined : (mldsaKeyOf?.(issuer) ?? undefined);
    return checkMembers({ mldsaPublicKey, requirePostQuantum });
  }

  private key(issuer: string | null): unknown {
    const key = issuer === null ? null : this.keyOf(issuer);
    return key === null || key === undefined ? null : publicKeyMember(key);
  }

  /**
   * Verify and admit a receipt. False when the ledger already holds it.
   *
   * @throws LimitRefusedError why it cannot be admitted.
   */
  append(receipt: SignedRecord): boolean {
    const text = recordText(receipt);
    const admitted = allowedOrThrow(
      limitsCall<LimitAnswer>({
        fn: 'reputation.admit',
        receipt: text,
        publicKey: this.key(issuerOf(text)),
        ...this.second(issuerOf(text)),
      })
    ) as LimitAnswer & { agent: string; issuer: string; digest: string; wholeDigest: string; idKey: unknown };
    const { agent, issuer, digest, wholeDigest, idKey } = admitted;
    // A digest and an issuer's id never look alike: one is a list.
    const byId = idKey === null || idKey === undefined ? null : JSON.stringify([idKey]);
    if (this.seen.has(digest) || (byId !== null && this.seen.has(byId))) return false;
    this.seen.add(digest);
    if (byId !== null) this.seen.add(byId);
    const held = this.receipts.get(agent) ?? [];
    held.push({ text, issuer, digest, wholeDigest });
    this.receipts.set(agent, held);
    return true;
  }

  /** The score from the receipts that count. */
  score(agent: string, options: { at?: Time } = {}): LedgerScore {
    const held = this.receipts.get(agent) ?? [];
    const publicKeys: Json = Object.create(null);
    const mldsaPublicKeys: Json = Object.create(null);
    for (const { issuer } of held) {
      const key = this.key(issuer);
      if (key !== null) publicKeys[issuer] = key;
      const { mldsaPublicKey } = this.second(issuer);
      if (mldsaPublicKey !== undefined) mldsaPublicKeys[issuer] = mldsaPublicKey;
    }
    return limitsCall<LedgerScore>({
      ...this.weights,
      fn: 'reputation.score',
      agent,
      receipts: held.map((receipt) => receipt.text),
      publicKeys,
      mldsaPublicKeys,
      requirePostQuantum: this.second(null).requirePostQuantum,
      at: protocolNow(options.at),
      excludedIds: [...this.excludedIds],
      excludedDigests: [...this.excludedDigests],
      excludedClaims: [...this.excludedClaims],
    });
  }

  /** How many receipts count for the agent. */
  count(agent: string): number {
    return counted(this.score(agent));
  }

  /** The Merkle root over the receipts that count, or null when there are none. */
  root(agent: string): string | null {
    return this.score(agent).evidenceRoot;
  }

  /** Leave out the receipt with this id. */
  exclude(receiptId: string): void {
    this.excludedIds.add(receiptId);
  }

  /** Leave out the receipt with this content digest ({@link receiptDigest}). */
  excludeDigest(digest: string): void {
    this.excludedDigests.add(digest);
  }

  /**
   * Check an arbiter's resolution and, when it upholds the dispute, leave the
   * receipt out. True when one the ledger holds was left out.
   */
  applyResolution(resolution: SignedRecord, arbiterPublicKey: BudgetPublicKey, options: RecordChecking = {}): boolean {
    const check = verifyDisputeResolution(resolution, arbiterPublicKey, options);
    if (!check.allowed || check.subject === null) throw new LimitRefusedError(check.reasons);
    if (check.subject.upheld !== true) return false;
    const named = (check.subject.receipt ?? {}) as { id?: unknown; digest?: unknown; claim?: unknown };
    if (typeof named.id !== 'string' || !named.id) throw new Error('the resolution names no receipt');
    // What the receipt says: a copy signed again is left out too, also when
    // this ledger never held the disputed receipt.
    if (typeof named.claim === 'string' && named.claim) this.excludedClaims.add(named.claim);
    const digest = named.digest;
    if (typeof digest !== 'string' || !digest) {
      this.exclude(named.id);
      return true;
    }
    this.excludeDigest(digest);
    return [...this.receipts.values()].some((held) =>
      held.some((receipt) => receipt.digest === digest || receipt.wholeDigest === digest)
    );
  }

  /** A signed score of the agent as the ledger has it now. */
  snapshot(
    issuer: Signer,
    agent: string,
    options: RecordSigning & { at?: Date; validSeconds?: number } = {}
  ): Promise<Json> {
    const score = this.score(agent, { at: options.at });
    return buildReputationCredential(issuer, {
      agent,
      score: score.score,
      evidenceRoot: score.evidenceRoot ?? undefined,
      receiptCount: counted(score),
      validSeconds: options.validSeconds,
      postQuantum: options.postQuantum,
      now: options.at,
    });
  }
}
