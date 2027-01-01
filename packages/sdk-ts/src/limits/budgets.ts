/**
 * Budgets: a signed limit on what an agent may spend per payment, day, month
 * and payee (new in 6.0.0). The rules, and every reason, are the
 * Rust core's; this module runs the store and signs.
 *
 * ```ts
 * import { BudgetVerifier, FileLimitStore, buildBudgetCredential } from '@vouch-protocol-official/sdk';
 *
 * const budget = await buildBudgetCredential(principal, { subjectDid: agentDid, currency: 'USD', daily: '100' });
 * const verifier = new BudgetVerifier(budget, {
 *   publicKey: await principal.getPublicKeyMultikey(),
 *   mldsaPublicKey: principal.publicKeyMLDSA(),
 *   agentDid,
 *   store: new FileLimitStore('/var/lib/myapp/limits.json'),
 * });
 * const verdict = await verifier.checkAndRecord('40', { currency: 'USD' });
 * ```
 *
 * To spend, call `checkAndRecord`: it checks and counts in one step.
 * `checkPayment` followed by `recordPayment` leaves a race and is for dry runs.
 */

import { KeyObject } from 'node:crypto';

import { toJsonText, wideWholeNumber } from '../core';
import { encodeEd25519Public } from '../multikey';
import { checkMembers, signRecord, type RecordChecking, type RecordSigning } from '../record-proofs';
import type { Signer } from '../signer';
import {
  LimitAnswer,
  LimitStore,
  allowedOrThrow,
  limitStoreOrDefault,
  limitsCall,
  protocolNow,
  runLimit,
} from './store';

/** The answer of one payment check. */
export interface BudgetVerdict {
  allowed: boolean;
  /** Codes such as `over_daily`. */
  reasons: string[];
  /** The figures behind the first limit that was passed, as decimal text. */
  numbers: Record<string, unknown> | null;
}

/** An amount of money. Text such as `"40.25"` is exact. */
export type BudgetAmount = string | bigint | number;

/** The issuer's Ed25519 key: Multikey text, a JWK, 32 raw bytes or a key object. */
export type BudgetPublicKey = string | Uint8Array | Record<string, unknown> | KeyObject;

export interface PaymentOptions {
  /** Required when the budget caps what each payee may get. */
  counterparty?: string;
  /** Required by `checkPayment` and `checkAndRecord`. */
  currency?: string;
  /** What the payment is for (default `"payments"`). */
  scope?: string;
  now?: Date | string;
}

function amountMember(amount: unknown): unknown {
  // Text for what a JSON number would not hold as it is written.
  if (typeof amount === 'bigint' || (typeof amount === 'number' && !Number.isFinite(amount))) return String(amount);
  // A whole number too large for JSON has lost its last digits already. The
  // core refuses it, and takes no amount written with an exponent.
  if (typeof amount === 'number' && wideWholeNumber(amount) !== null) return amount.toExponential();
  return amount === undefined ? null : amount;
}

export function publicKeyMember(key: unknown): unknown {
  if (key instanceof Uint8Array) return encodeEd25519Public(key);
  if (key instanceof KeyObject) {
    return (key.type === 'private' ? null : key.export({ format: 'jwk' })) as unknown;
  }
  return key === undefined ? null : key;
}

/** The credential as text, taken once so a later change to the object does nothing. */
function credentialText(credential: unknown): string | null {
  if (typeof credential === 'string') return credential;
  try {
    return toJsonText(credential);
  } catch {
    return null; // the core refuses every payment under it
  }
}

export interface BudgetVerifierOptions extends RecordChecking {
  /** The Ed25519 key of the credential's issuer. `mldsaPublicKey` is its ML-DSA key. */
  publicKey: BudgetPublicKey;
  /** The DID of the agent making the payments. */
  agentDid: string;
  /** Where the totals are kept (default: one memory store for the process). */
  store?: LimitStore | null;
  /** The issuer whose key `publicKey` is; any other issuer is refused. */
  issuerDid?: string;
}

/**
 * Holds payments to a budget credential. The totals of the day and of the
 * month belong to the issuer, the agent, the currency and the scopes, so a
 * renewed budget carries them on. They are kept in the store, not in this
 * object. A total the store cannot give is a refusal.
 *
 * @example
 * ```ts
 * import { BudgetVerifier, MemoryLimitStore, buildBudgetCredential, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bossId = await generateDidKeyIdentity();
 * const boss = Signer.fromKeypair(bossId);
 * const budget = await buildBudgetCredential(boss, { subjectDid: 'did:example:agent', currency: 'USD', daily: '100' });
 * const publicKey = await boss.getPublicKeyMultikey();
 * const mldsaPublicKey = boss.publicKeyMLDSA();
 * const verifier = new BudgetVerifier(budget, { publicKey, mldsaPublicKey, agentDid: 'did:example:agent', store: new MemoryLimitStore() });
 * console.log((await verifier.checkAndRecord('60', { currency: 'USD' })).allowed); // true
 * console.log((await verifier.checkAndRecord('60', { currency: 'USD' })).reasons); // ['over_daily']
 * ```
 */
export class BudgetVerifier {
  private readonly request: Record<string, unknown>;
  private readonly store: LimitStore;

  constructor(credential: Record<string, unknown> | string, options: BudgetVerifierOptions) {
    const { publicKey, agentDid, store, issuerDid } = options;
    if (issuerDid !== undefined && (typeof issuerDid !== 'string' || !issuerDid)) {
      throw new Error('issuerDid must be a DID, or left out');
    }
    this.store = limitStoreOrDefault(store);
    this.request = {
      credential: credentialText(credential),
      publicKey: publicKeyMember(publicKey),
      ...checkMembers(options),
      agentDid: agentDid ?? null,
      ...(issuerDid === undefined ? {} : { issuerDid }),
    };
  }

  private run(fn: string, payment: Record<string, unknown> | null, now?: Date | string): Promise<LimitAnswer> {
    return runLimit(this.store, {
      ...this.request,
      fn,
      now: protocolNow(now),
      ...(payment === null ? {} : { payment }),
    });
  }

  private async verdict(fn: string, amount: BudgetAmount, options: PaymentOptions): Promise<BudgetVerdict> {
    const answer = await this.run(
      fn,
      {
        amount: amountMember(amount),
        counterparty: options.counterparty,
        currency: options.currency,
        scope: options.scope,
      },
      options.now
    );
    return { allowed: answer.allowed === true, reasons: answer.reasons, numbers: answer.numbers };
  }

  /** Check a payment and count nothing. */
  checkPayment(amount: BudgetAmount, options: PaymentOptions = {}): Promise<BudgetVerdict> {
    return this.verdict('budget.check', amount, options);
  }

  /** Check a payment and, if it is allowed, count it, in one step. */
  checkAndRecord(amount: BudgetAmount, options: PaymentOptions = {}): Promise<BudgetVerdict> {
    return this.verdict('budget.spend', amount, options);
  }

  /**
   * Count a payment that was already made, whatever the limits say.
   *
   * @throws LimitRefusedError it was not counted.
   */
  async recordPayment(amount: BudgetAmount, options: { counterparty?: string; now?: Date | string } = {}): Promise<void> {
    allowedOrThrow(
      await this.run(
        'budget.record',
        { amount: amountMember(amount), counterparty: options.counterparty },
        options.now
      )
    );
  }

  /**
   * Start the totals again at zero, for every budget that shares them. For the
   * person who runs the verifier, after a wrong clock or a record that cannot
   * be read.
   *
   * @throws LimitRefusedError nothing was changed.
   */
  async resetTotals(options: { now?: Date | string } = {}): Promise<void> {
    allowedOrThrow(await this.run('budget.reset', null, options.now));
  }
}

export interface BudgetCredentialOptions extends RecordSigning {
  /** The agent the budget is for. */
  subjectDid: string;
  currency: string;
  perTransaction?: BudgetAmount;
  daily?: BudgetAmount;
  monthly?: BudgetAmount;
  /** A cap for each named payee. Anyone it does not name has no cap, so set `daily` too. */
  perCounterparty?: Record<string, BudgetAmount>;
  /** What the budget may be spent on (default `["payments"]`). */
  scope?: string[];
  /** How long it lasts (default one day). */
  validSeconds?: number;
  now?: Date;
}

/**
 * A budget credential signed by the principal that grants it (`signer`).
 *
 * @example
 * ```ts
 * import { buildBudgetCredential, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bossId = await generateDidKeyIdentity();
 * const boss = Signer.fromKeypair(bossId);
 * const budget = await buildBudgetCredential(boss, {
 *   subjectDid: 'did:example:agent',
 *   currency: 'USD',
 *   perTransaction: '25',
 *   daily: '100',
 * });
 * console.log(budget.proof);
 * ```
 */
export async function buildBudgetCredential(
  signer: Signer,
  options: BudgetCredentialOptions
): Promise<Record<string, unknown>> {
  const { now = new Date(), perCounterparty, perTransaction, daily, monthly, postQuantum, ...rest } = options;
  const limit = (amount: BudgetAmount | undefined): unknown => (amount === undefined ? undefined : amountMember(amount));
  const caps =
    perCounterparty === undefined
      ? undefined
      : Object.fromEntries(Object.entries(perCounterparty).map(([name, cap]) => [name, amountMember(cap)]));
  const { credential } = limitsCall<{ credential: Record<string, unknown> }>({
    ...rest,
    fn: 'budget.build',
    issuer: signer.getDid(),
    perTransaction: limit(perTransaction),
    daily: limit(daily),
    monthly: limit(monthly),
    perCounterparty: caps,
    now: protocolNow(now),
  });
  return signRecord(signer, credential, { postQuantum, created: now });
}

/**
 * Check one payment an outside mandate states (`amount`, `currency` and
 * optionally `payee`) against the budget's own limits. Nothing is read from a
 * store and nothing is counted.
 *
 * @example
 * ```ts
 * import { buildBudgetCredential, verifyMandateWithinBudget, Signer, generateDidKeyIdentity } from '@vouch-protocol-official/sdk';
 *
 * const bossId = await generateDidKeyIdentity();
 * const boss = Signer.fromKeypair(bossId);
 * const budget = await buildBudgetCredential(boss, { subjectDid: 'did:example:agent', currency: 'USD', daily: '100' });
 * const publicKey = await boss.getPublicKeyMultikey();
 * const verdict = verifyMandateWithinBudget(
 *   budget,
 *   { amount: '40', currency: 'USD' },
 *   { budgetPublicKey: publicKey, budgetMldsaPublicKey: boss.publicKeyMLDSA(), agentDid: 'did:example:agent' },
 * );
 * console.log(verdict.allowed); // true
 * ```
 */
export function verifyMandateWithinBudget(
  credential: Record<string, unknown> | string,
  mandate: Record<string, unknown>,
  options: {
    /** The Ed25519 key of the budget's issuer. */
    budgetPublicKey: BudgetPublicKey;
    /** Its ML-DSA key (raw bytes or a "u" Multikey), to check the budget's second signature (new in 5.1.0 of Vouch Protocol). */
    budgetMldsaPublicKey?: Uint8Array | string;
    /** `false` takes a budget with one signature, made with 5.0.0 or older (new in 5.1.0 of Vouch Protocol). */
    requirePostQuantum?: boolean;
    agentDid: string;
    now?: Date | string;
    scope?: string;
  }
): BudgetVerdict {
  const answer = limitsCall<LimitAnswer>({
    fn: 'budget.mandate',
    credential: credentialText(credential),
    publicKey: publicKeyMember(options.budgetPublicKey),
    ...checkMembers({ mldsaPublicKey: options.budgetMldsaPublicKey, requirePostQuantum: options.requirePostQuantum }),
    agentDid: options.agentDid ?? null,
    now: protocolNow(options.now),
    mandate: mandate ?? null,
    scope: options.scope,
  });
  return { allowed: answer.allowed === true, reasons: answer.reasons, numbers: answer.numbers };
}
