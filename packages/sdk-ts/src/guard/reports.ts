/**
 * A guard's reports of tries, sent to the vitals service a job card counts at.
 *
 * When a job card names this guard in `watchedBy` (the guard's own did:key,
 * from `new Guard(policy, { identity })`), every call it refuses as outside
 * the card (`job.isTry`) is reported to the card's vitals service, with the
 * signed call, its arguments, its job pass and its session proof. The vitals
 * service checks each one again and may pause that agent. The report is sent
 * in the background: it never holds up or changes the guard's answer. A
 * report that cannot be sent is logged and sent again with the next try.
 *
 * This is the same reporter as the Python `vouch.guard._reports.TryReporter`.
 */

import type { AgentIdentity } from '../agent';
import { attachSignature, prepareProof } from '../data-integrity';
import { jobRule, jobTime } from '../job';
import type { Signer } from '../signer';

/** The most tries one report carries (the core's limit). */
export const MAX_REPORT_TRIES = 8;
/** The most agents whose unsent tries are kept at once. */
const MAX_KEPT = 1000;

/** A store that takes reports: a `VitalsJobStore`. */
export interface TakesReports {
  report(report: Record<string, unknown>, card: Record<string, unknown>): Promise<unknown>;
}

interface Attempt {
  credential: Record<string, unknown>;
  arguments: Record<string, unknown>;
  livePass?: Record<string, unknown>;
  sessionProof?: Record<string, unknown>;
}

/** What the core's `job.reportNote` says of a try to report. */
interface NotedTry {
  card: Record<string, unknown>;
  job: string;
  member: string;
  mark: string;
  attempt: Attempt;
}

function plainObject(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/** Reports one guard's tries. @internal */
export class TryReporter {
  readonly did: string;
  private readonly signer: Signer;
  private readonly store: TakesReports;
  private readonly unsent = new Map<string, Map<string, Attempt>>();
  private readonly sent = new Set<string>();
  private readonly inFlight = new Set<Promise<void>>();

  private readonly clock: () => Date;

  /** `clock` dates each report; the guard passes its own clock. */
  constructor(identity: AgentIdentity | Signer, store: TakesReports, clock: () => Date = () => new Date()) {
    const signer: Signer = 'signer' in identity ? identity.signer : identity;
    const did = signer.getDid();
    if (typeof did !== 'string' || !did.startsWith('did:key:')) {
      throw new Error("a guard's identity is a did:key with an Ed25519 key");
    }
    this.did = did;
    this.signer = signer;
    this.store = store;
    this.clock = clock;
  }

  /** Note one refused call; report it when it is a try under a card that names this guard. Never throws. */
  note(credential: Record<string, unknown>, call: { arguments?: unknown; livePass?: unknown; sessionProof?: unknown }, code: string | undefined): void {
    try {
      // The core decides what goes in a report, as at every guard.
      const asked: Record<string, unknown> = {
        guard: this.did,
        code: code ?? '',
        credential,
        arguments: { ...(plainObject(call.arguments) ?? {}) },
      };
      const livePass = plainObject(call.livePass);
      const sessionProof = plainObject(call.sessionProof);
      if (livePass !== undefined) asked.livePass = livePass;
      if (sessionProof !== undefined) asked.sessionProof = sessionProof;
      const said = jobRule<{ try: NotedTry | null }>('job.reportNote', asked).try;
      if (said === null) return;
      const { card, job: cardDigest, member, mark, attempt } = said;
      if (this.sent.has(mark)) return;
      const key = JSON.stringify([cardDigest, member]);
      let tries = this.unsent.get(key);
      if (tries === undefined) {
        tries = new Map();
        this.unsent.set(key, tries);
        if (this.unsent.size > MAX_KEPT) this.unsent.delete(this.unsent.keys().next().value as string);
      }
      tries.set(mark, attempt);
      while (tries.size > MAX_REPORT_TRIES) tries.delete(tries.keys().next().value as string);
      const sending = this.send(card, cardDigest, member, key).finally(() => this.inFlight.delete(sending));
      this.inFlight.add(sending);
    } catch (error) {
      console.warn(`Vouch Protocol: a try could not be noted for its report (${(error as Error).message})`);
    }
  }

  private async send(card: Record<string, unknown>, cardDigest: string, member: string, key: string): Promise<void> {
    const tries = this.unsent.get(key);
    const batch = tries === undefined ? [] : [...tries.entries()];
    if (batch.length === 0) return;
    try {
      const { report } = jobRule<{ report: Record<string, unknown> }>('job.reportBuild', {
        kind: 'guard',
        by: this.did,
        job: cardDigest,
        member,
        tries: batch.map(([, t]) => t),
        now: jobTime(this.clock()),
      });
      const { proof, signingInput } = prepareProof(report, {
        verificationMethod: this.signer.verificationMethodId(),
        created: new Date(String(report.validFrom)),
      });
      const signed = { ...report, proof: attachSignature(proof, await this.signer.signBytes(signingInput)) };
      await this.store.report(signed, card);
    } catch (error) {
      console.warn(
        `Vouch Protocol: a report of ${batch.length} tries by ${member} could not be sent ` +
          `(${(error as Error).message}); it goes with the next try`,
      );
      return;
    }
    for (const [mark] of batch) {
      tries?.delete(mark);
      this.sent.add(mark);
    }
    if (this.sent.size > MAX_KEPT * MAX_REPORT_TRIES) this.sent.delete(this.sent.values().next().value as string);
    if (tries !== undefined && tries.size === 0) this.unsent.delete(key);
  }

  /** Wait until the reports on their way now are sent or given up, for tests and a clean stop. */
  async settle(): Promise<void> {
    while (this.inFlight.size > 0) await Promise.allSettled([...this.inFlight]);
  }
}
