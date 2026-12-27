/**
 * Reputation (new in the next release), as `vouch.profiles.reputation` does it
 * in Python. {@link ReputationLedger} collects receipts that others signed
 * about an agent and works out the same score everyone else would from them.
 * {@link ReputationEngine} keeps a simple score of your own in a limit store:
 * it goes up with success and down with failure. The rules, and every reason,
 * are the Rust core's. An error is a refusal.
 */

import { proofCall } from '../proof-rules';
import { exactJsonText } from '../jcs';
import { unb64 } from '../core';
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

async function signed(issuer: Signer, name: string, request: Json, now: Date = new Date()): Promise<Json> {
  const { credential } = limitsCall<{ credential: Json }>({
    ...request,
    fn: `reputation.${name}`,
    issuer: issuer.getDid(),
    now: protocolNow(now),
  });
  return issuer.attachProof(credential, { created: now });
}

interface ReceiptOptions {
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

/** A signed receipt for one interaction. */
export function buildStateReceipt(relyingParty: Signer, options: StateReceiptOptions): Promise<Json> {
  const { now, ...members } = options;
  return signed(relyingParty, 'receipt', { ...members, kind: 'state' }, now);
}

/** A signed receipt for a penalty. */
export function buildPenaltyReceipt(authority: Signer, options: PenaltyReceiptOptions): Promise<Json> {
  const { now, ...members } = options;
  return signed(authority, 'receipt', { ...members, kind: 'penalty' }, now);
}

/** A receipt's content digest: its canonical form without the proof. */
export function receiptDigest(receipt: Json): string {
  const { digest } = proofCall<{ digest: string }>({ op: 'contentDigest', document: receipt });
  return `u${Buffer.from(unb64(digest)).toString('base64url')}`;
}

/** A signed dispute of a receipt. */
export function buildDispute(challenger: Signer, receipt: SignedRecord, reason: string, now?: Date): Promise<Json> {
  return signed(challenger, 'dispute', { receipt: recordText(receipt), reason }, now);
}

/** An arbiter's signed answer to a dispute. */
export function buildDisputeResolution(
  arbiter: Signer,
  dispute: SignedRecord,
  upheld: boolean,
  options: { rationale?: string; now?: Date } = {}
): Promise<Json> {
  return signed(
    arbiter,
    'resolution',
    { dispute: recordText(dispute), upheld, rationale: options.rationale },
    options.now
  );
}

export interface ReputationCredentialOptions {
  agent: string;
  /** `{version, composite, dimensions}`. */
  score: Json;
  evidenceRoot?: string;
  receiptCount?: number;
  validSeconds?: number;
  credentialId?: string;
  now?: Date;
}

/** A signed score at one moment. */
export function buildReputationCredential(issuer: Signer, options: ReputationCredentialOptions): Promise<Json> {
  const { now, ...members } = options;
  return signed(issuer, 'snapshot', members, now);
}

/** One thing a proof says about a score. */
export interface ScorePredicate {
  path: string;
  op: string;
  value: number;
}

export interface ReputationProofOptions {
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

/** A signed proof that says whether each predicate holds, and never the score. */
export function buildReputationProof(issuer: Signer, options: ReputationProofOptions): Promise<Json> {
  const { now, ...members } = options;
  return signed(issuer, 'proof', members, now);
}

/** Where an agent publishes its receipts. */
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

function verify(type: string, record: SignedRecord, publicKey: BudgetPublicKey, more: Json = {}): RecordCheck {
  const answer = limitsCall<LimitAnswer>({
    ...more,
    fn: 'reputation.verify',
    type,
    record: recordText(record),
    publicKey: publicKeyMember(publicKey),
  });
  return {
    allowed: answer.allowed === true,
    reasons: answer.reasons,
    subject: (answer.subject ?? null) as Json | null,
    assertions: (answer.assertions ?? null) as unknown[] | null,
  };
}

export function verifyStateReceipt(receipt: SignedRecord, publicKey: BudgetPublicKey): RecordCheck {
  return verify('state', receipt, publicKey);
}

export function verifyPenaltyReceipt(receipt: SignedRecord, publicKey: BudgetPublicKey): RecordCheck {
  return verify('penalty', receipt, publicKey);
}

export function verifyDispute(dispute: SignedRecord, publicKey: BudgetPublicKey): RecordCheck {
  return verify('dispute', dispute, publicKey);
}

export function verifyDisputeResolution(resolution: SignedRecord, publicKey: BudgetPublicKey): RecordCheck {
  return verify('resolution', resolution, publicKey);
}

/** Check a signed score and its dates. `subject`, when given, must be the agent it is about. */
export function verifyReputationCredential(
  credential: SignedRecord,
  publicKey: BudgetPublicKey,
  options: { subject?: string; at?: Time } = {}
): RecordCheck {
  return verify('snapshot', credential, publicKey, { subject: options.subject, at: protocolNow(options.at) });
}

/** Check a proof of a score. `require` is the predicates it must show. */
export function verifyReputationProof(
  proof: SignedRecord,
  publicKey: BudgetPublicKey,
  options: { subject?: string; require?: ScorePredicate[]; audience?: string; at?: Time } = {}
): RecordCheck {
  return verify('proof', proof, publicKey, { ...options, at: protocolNow(options.at) });
}

// ---------------------------------------------------------------------------
// Deciding
// ---------------------------------------------------------------------------

/** How good a score must be: thresholds, or the default for a level of stakes. */
export type ReputationPolicy =
  | { minComposite?: number; minDimensions?: Record<string, number>; maxAgeSeconds?: number }
  | { stakes: string };

/** The default policy for `high`, `medium` or `low` stakes. Another word is refused when used. */
export function policyForStakes(level: string): ReputationPolicy {
  return { stakes: level };
}

/**
 * The score to judge: a signed score and its issuer's key, or one you worked
 * out yourself. Nothing signs `computed`, so never fill it from what someone
 * else sent.
 */
export type ReputationValue =
  | { snapshot: SignedRecord; publicKey: BudgetPublicKey }
  | { computed: { composite: number; dimensions?: Record<string, number> } };

export interface ReputationDecision {
  allowed: boolean;
  reasons: string[];
  composite: number | null;
  /** The dimensions that fell short. */
  below: unknown[];
}

/** Whether a score is good enough for one subject. */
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

/** What {@link ReputationLedger.score} gives. */
export interface LedgerScore {
  /** `{version, composite, dimensions, support, count}`. */
  score: Json;
  receiptCount: number;
  evidenceRoot: string | null;
  leftOut: { index: number; reason: string }[];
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

/** Verified receipts in memory, each counted once. */
export class ReputationLedger {
  private readonly receipts = new Map<string, HeldReceipt[]>();
  private readonly seen = new Set<string>();
  private readonly excludedIds = new Set<string>();
  private readonly excludedDigests = new Set<string>();

  /** `keyOf` gives an issuer's key, or null when you do not know it. */
  constructor(
    private readonly keyOf: (did: string) => BudgetPublicKey | null | undefined,
    private readonly weights: ScoreOptions = {}
  ) {}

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
      limitsCall<LimitAnswer>({ fn: 'reputation.admit', receipt: text, publicKey: this.key(issuerOf(text)) })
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
    for (const { issuer } of held) {
      const key = this.key(issuer);
      if (key !== null) publicKeys[issuer] = key;
    }
    return limitsCall<LedgerScore>({
      ...this.weights,
      fn: 'reputation.score',
      agent,
      receipts: held.map((receipt) => receipt.text),
      publicKeys,
      at: protocolNow(options.at),
      excludedIds: [...this.excludedIds],
      excludedDigests: [...this.excludedDigests],
    });
  }

  private counted(agent: string, score: LedgerScore): number {
    return Math.max(0, (this.receipts.get(agent)?.length ?? 0) - score.leftOut.length);
  }

  /** How many receipts count for the agent. */
  count(agent: string): number {
    return this.counted(agent, this.score(agent));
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
  applyResolution(resolution: SignedRecord, arbiterPublicKey: BudgetPublicKey): boolean {
    const check = verifyDisputeResolution(resolution, arbiterPublicKey);
    if (!check.allowed || check.subject === null) throw new LimitRefusedError(check.reasons);
    if (check.subject.upheld !== true) return false;
    const named = (check.subject.receipt ?? {}) as { id?: unknown; digest?: unknown };
    if (typeof named.id !== 'string' || !named.id) throw new Error('the resolution names no receipt');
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
    options: { at?: Date; validSeconds?: number } = {}
  ): Promise<Json> {
    const score = this.score(agent, { at: options.at });
    return buildReputationCredential(issuer, {
      agent,
      score: score.score,
      evidenceRoot: score.evidenceRoot ?? undefined,
      receiptCount: this.counted(agent, score),
      validSeconds: options.validSeconds,
      now: options.at,
    });
  }
}
