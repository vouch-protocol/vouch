/**
 * Every case of every test-vectors/pacing/<part>.json, played through the
 * public functions and compared exactly. The answers are Python's.
 */

import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { core, coreMessage, stripKind } from '../src/core';
import * as sdk from '../src';

interface Rule {
  call: (...args: any[]) => unknown;
  /** The answer's only member, when the function gives that alone. */
  member?: string;
  /** The request member the function takes as its one argument. */
  positional?: string;
  /** The request member a builder fills with its signer's DID. */
  signer?: string;
}

const RULES: Record<string, Rule> = {
  'ordering.headFailure': { call: sdk.logHeadFailure, member: 'reason', positional: 'log' },
  'ordering.currentSize': { call: sdk.logCurrentSize, member: 'size', positional: 'log' },
  'ordering.verifiedHead': { call: sdk.verifiedLogHead, member: 'subject' },
  'ordering.consistentWithHead': { call: sdk.consistentWithLogHead, member: 'consistent' },
  'ordering.logEvidence': { call: sdk.logEvidence, member: 'evidence' },
  'ordering.scanEvidence': { call: sdk.scanEvidence, member: 'evidence' },
  'ordering.asRecord': { call: sdk.recordFromEntry, member: 'record', positional: 'entry' },
  'ordering.isOpaque': { call: sdk.isOpaqueEntry, member: 'opaque', positional: 'entry' },
  'ordering.signedForm': { call: sdk.signedForm, member: 'record', positional: 'record' },
  'ordering.positionKey': { call: sdk.positionKey, member: 'key', positional: 'record' },
  'ordering.contentKey': { call: sdk.contentKey, member: 'key', positional: 'record' },
  'ordering.provenPositions': { call: sdk.provenPositions, member: 'positions' },
  'ordering.provePosition': { call: sdk.provePosition, member: 'position' },
  'ordering.readLog': { call: sdk.readLog,  },
  'ordering.assertedIndex': { call: sdk.assertedIndex, member: 'index' },
  'ordering.claimedIndexConflicts': { call: sdk.claimedIndexConflicts, member: 'conflicts' },
  'ordering.evidenceFor': { call: sdk.evidenceFor, member: 'evidence' },
  'recursion.authorshipCredential': { call: sdk.authorshipCredential, member: 'credential', signer: 'author' },
  'recursion.humanReview': { call: sdk.humanReview, member: 'credential', signer: 'reviewer' },
  'recursion.distances': { call: sdk.humanDistances,  },
  'recursion.stepCredential': { call: sdk.pipelineStepCredential, member: 'credential', signer: 'operator' },
  'recursion.checkStep': { call: sdk.checkPipelineStep, member: 'reasons' },
  'fuse.requiredSteps': { call: sdk.requiredDelaySteps, member: 'steps' },
  'fuse.deriveSeed': { call: sdk.deriveDelaySeed, member: 'seed' },
  'fuse.evaluate': { call: sdk.evaluateDelay, member: 'proof' },
  'fuse.verify': { call: sdk.verifyDelay, member: 'valid' },
  'fuse.advancementCredential': { call: sdk.advancementCredential, member: 'credential', signer: 'operator' },
  'fuse.checkAdvancement': { call: sdk.checkAdvancement, member: 'reasons' },
  'fuse.stageUnlock': { call: sdk.stageUnlock, member: 'unlocked' },
  'dissent.concernObject': { call: sdk.concernObject, member: 'concern' },
  'dissent.subjectTag': { call: sdk.subjectTag, member: 'subjectTag' },
  'dissent.sealConcern': { call: sdk.sealConcern, member: 'sealed' },
  'dissent.unsealConcern': { call: sdk.unsealConcern, member: 'concern' },
  'dissent.escrowKeypair': { call: sdk.escrowKeypair,  },
  'dissent.registerConcern': { call: sdk.registerConcern,  },
  'dissent.corroborationCount': { call: sdk.corroborationCount, member: 'count' },
  'dissent.livenessChain': { call: sdk.livenessChain, member: 'chain' },
  'dissent.pulse': { call: sdk.pulseLivenessChain,  },
  'dissent.lapsed': { call: sdk.livenessLapsed, member: 'lapsed' },
  'dissent.evaluateRelease': { call: sdk.evaluateConcernRelease,  },
  'dissent.verifyRelease': { call: sdk.verifyConcernRelease, member: 'reasons' },
  'prereg.configurationDigest': { call: sdk.configurationDigest, member: 'digest', positional: 'configuration' },
  'prereg.evaluationPlanDigest': { call: sdk.evaluationPlanDigest, member: 'digest', positional: 'evaluationPlan' },
  'prereg.registrationDigest': { call: sdk.stepRegistrationDigest, member: 'digest', positional: 'registration' },
  'prereg.registerStep': { call: sdk.registerStep, member: 'credential', signer: 'operator' },
  'prereg.objectToStep': { call: sdk.objectToStep, member: 'credential', signer: 'objector' },
  'prereg.issueExecution': { call: sdk.issueExecution, member: 'credential', signer: 'operator' },
  'prereg.windowClosesAt': { call: sdk.objectionWindowClosesAt, member: 'closesAt', positional: 'registration' },
  'prereg.decideAdmission': { call: sdk.decideStepAdmission,  },
  'prereg.publishResults': { call: sdk.publishStepResults, member: 'credential', signer: 'operator' },
  'prereg.checkResults': { call: sdk.checkStepResults, member: 'divergences' },
  'redline.threshold': { call: sdk.redlineThreshold, member: 'threshold', positional: 'threshold' },
  'redline.thresholdFromDict': { call: sdk.redlineThresholdFromValue, member: 'threshold', positional: 'value' },
  'redline.crossed': { call: sdk.thresholdCrossed, member: 'crossed' },
  'redline.commitPolicy': { call: sdk.commitRedlinePolicy, member: 'policy' },
  'redline.policyRoot': { call: sdk.redlinePolicyRoot, positional: 'policy' },
  'redline.openThreshold': { call: sdk.openThreshold, member: 'reveal' },
  'redline.verifyOpen': { call: sdk.verifyOpenedThreshold, member: 'reasons' },
  'redline.publishPolicy': { call: sdk.publishRedlinePolicy, member: 'credential', signer: 'operator' },
  'redline.measurementRecord': { call: sdk.measurementRecord, member: 'credential', signer: 'evaluator' },
  'redline.checkOrdering': { call: sdk.checkRedlineOrdering,  },
  'redline.verifyAmendmentChain': { call: sdk.verifyPolicyAmendments,  },
  'disclosure.openRound': { call: sdk.openDisclosureRound, member: 'credential', signer: 'convenor' },
  'disclosure.descriptorDigest': { call: sdk.descriptorDigest, member: 'digest', positional: 'descriptor' },
  'disclosure.commitmentPayload': { call: sdk.measurementCommitmentPayload, member: 'payload' },
  'disclosure.commitMeasurement': { call: sdk.commitMeasurement, member: 'credential', signer: 'participant' },
  'disclosure.revealMeasurement': { call: sdk.revealMeasurement, member: 'credential', signer: 'participant' },
  'disclosure.isClosed': { call: sdk.disclosureRoundClosed, member: 'closed' },
  'disclosure.collectRound': { call: sdk.collectDisclosureRound,  },
  'disclosure.closureRecord': { call: sdk.disclosureClosureRecord, member: 'credential', signer: 'signer' },
  'disclosure.evaluatePredicate': { call: sdk.evaluateDisclosurePredicate, member: 'evaluation' },
  'disclosure.absoluteFromOrdinal': { call: sdk.absoluteFromOrdinal, member: 'value' },
  'oversight.receiptKey': { call: sdk.oversightReceiptKey, member: 'key' },
  'oversight.oversightReceipt': { call: sdk.oversightReceipt, member: 'credential', signer: 'performer' },
  'oversight.register': { call: sdk.registerOversightMeasure, member: 'ledger' },
  'oversight.available': { call: sdk.availableOversight, member: 'available' },
  'oversight.spend': { call: sdk.spendOversight, member: 'ledger' },
  'oversight.accumulate': { call: sdk.accumulateOversight,  },
  'oversight.checkRatio': { call: sdk.checkOversightRatio, member: 'reasons' },
  'oversight.authorizeStep': { call: sdk.authorizeOversightStep, signer: 'operator' },
  'oversight.verifyAuthorization': { call: sdk.verifyOversightAuthorization, member: 'reasons' },
  'oversight.receiptNonces': { call: sdk.receiptNonces, member: 'nonces', positional: 'receipts' },
  'custody.computeMandate': { call: sdk.computeMandate, member: 'credential', signer: 'issuer' },
  'custody.mandateId': { call: sdk.mandateId, member: 'mandateId', positional: 'mandate' },
  'custody.allocationReceipt': { call: sdk.allocationReceipt, member: 'credential', signer: 'signerDid' },
  'custody.admissionLimit': { call: sdk.admissionLimit,  },
  'custody.admit': { call: sdk.admitWorkload, signer: 'signerDid' },
  'custody.declaredLedger': { call: sdk.declaredComputeLedger, member: 'credential', signer: 'operator' },
  'custody.reconcile': { call: sdk.reconcileCompute, member: 'divergences' },
  'custody.providerAggregate': { call: sdk.providerAggregate, member: 'credential', signer: 'signerDid' },
  'restraint.workloadCommitment': { call: sdk.workloadCommitment, member: 'workload' },
  'restraint.workRecord': { call: sdk.workRecord, signer: 'device' },
  'restraint.periodAccounting': { call: sdk.periodAccounting,  },
  'restraint.newSampleSeed': { call: sdk.newSampleSeed, member: 'seed' },
  'restraint.seedDigest': { call: sdk.sampleSeedDigest, member: 'seedDigest', positional: 'seed' },
  'restraint.seedCommitment': { call: sdk.sampleSeedCommitment, member: 'entry' },
  'restraint.seedReveal': { call: sdk.sampleSeedReveal, member: 'entry' },
  'restraint.sampleSeedFor': { call: sdk.sampleSeedFor, member: 'seedRoot' },
  'restraint.sampleWorkloads': { call: sdk.sampleWorkloads, member: 'selected' },
  'restraint.requiredSampleSize': { call: sdk.requiredSampleSize, member: 'sampleSize' },
  'restraint.buildOpenings': { call: sdk.buildRestraintOpenings, member: 'openings' },
  'restraint.attestRestraint': { call: sdk.attestRestraint, member: 'credential', signer: 'operator' },
  'restraint.verifyRestraint': { call: sdk.verifyRestraint,  },
};

const PARTS = [...new Set(Object.keys(RULES).map((rule) => rule.split('.')[0]))];
const RANDOM_ONLY = ['dissent.escrowKeypair', 'restraint.newSampleSeed'];

/**
 * A number JavaScript cannot hold as Python wrote it: a whole number written
 * as a float, or one past 2^53.
 */
const WRITTEN = /("(?:\\.|[^"\\])*")|(?<![\d.eE+-])(-?\d+\.0(?![\d])|-?\d{16,}(?![\d.eE])|-?\d+(?:\.\d+)?e\+\d+)/g;

/** The request as Python wrote it, when JavaScript would write it otherwise. */
function asWritten(marked: unknown): string | null {
  const text = JSON.stringify(marked);
  return text.includes('"#num:') ? text.replace(/"#num:([^"]*)"/g, '$1') : null;
}

let signerKey: Record<string, unknown>;

async function play(rule: Rule, request: Record<string, any>): Promise<unknown> {
  const { fn: _fn, ...members } = request;
  const args: unknown[] = [];
  if (rule.signer) {
    signerKey ??= (await sdk.generateDidKeyIdentity()).privateKeyJwk as unknown as Record<string, unknown>;
    args.push(new sdk.Signer({ privateKey: signerKey as never, did: members[rule.signer] }));
    delete members[rule.signer];
  }
  if (rule.positional) args.push(members[rule.positional]);
  else if (Object.keys(members).length > 0) args.push(members);
  const answer = await rule.call(...args);
  return rule.member === undefined ? answer : { [rule.member]: answer };
}

/** An answer with the proof a builder added taken off again. */
function unsigned(answer: any): any {
  for (const member of ['credential', 'receipt']) {
    if (answer?.[member]?.proof !== undefined) {
      const { proof: _proof, ...rest } = answer[member];
      answer = { ...answer, [member]: rest };
    }
  }
  return answer;
}

/** The members of an answer that fresh random bytes go into. */
const RANDOM = ['sealed', 'entryDigest'];

/** JSON has one zero, so a minus zero is read as zero. */
function plain(value: unknown): any {
  return JSON.parse(JSON.stringify(value));
}

function compare(one: any, given: any): void {
  const want = plain(one.answer);
  const answer = plain(given);
  if (one.opens === undefined) {
    expect(answer).toEqual(want);
    return;
  }
  const rest = (from: any) => Object.fromEntries(Object.entries(from).filter(([k]) => !RANDOM.includes(k)));
  expect(rest(answer)).toEqual(rest(want));
  const escrowPrivateKey = vector('dissent').escrowPrivateKey;
  expect(sdk.unsealConcern({ sealed: answer.sealed, escrowPrivateKey })).toEqual(one.opens);
}

const texts = new Map<string, string>();

function text(part: string): string {
  if (!texts.has(part)) {
    texts.set(part, readFileSync(join(__dirname, `../../../test-vectors/pacing/${part}.json`), 'utf8'));
  }
  return texts.get(part)!;
}

function vector(part: string): any {
  return JSON.parse(text(part));
}

/** Run one case and compare it with what Python answered or refused. */
async function check(one: any, run: () => unknown): Promise<void> {
  let answer: unknown;
  try {
    answer = await run();
  } catch (error) {
    expect(one.error, `${one.name}: ${error}`).toBeDefined();
    if (typeof one.error === 'string' && one.error) {
      expect(stripKind(coreMessage(error)), one.name).toBe(one.error);
    }
    return;
  }
  expect(one.error, `${one.name} was not refused`).toBeUndefined();
  try {
    compare(one, unsigned(answer));
  } catch (error) {
    throw new Error(`${one.name}: ${(error as Error).message}`);
  }
}

/** Whether the core, given `request` as it is, answers or refuses as Python did. */
async function answersAsPython(one: any, request: string): Promise<boolean> {
  try {
    await check(one, () => JSON.parse(core().limitsRules(request)));
    return true;
  } catch {
    return false;
  }
}

describe.each(PARTS)('pacing.%s vectors', (part) => {
  const cases = vector(part).cases as any[];
  const marked = JSON.parse(text(part).replace(WRITTEN, (_m, str, num) => str ?? `"#num:${num}"`)).cases;

  it('plays every case', async () => {
    const throughTheFunction = new Set<string>();
    for (const [at, one] of cases.entries()) {
      const name = one.request.fn.replace('pacing.', '');
      const rule = RULES[name];
      expect(rule, name).toBeDefined();
      const raw = asWritten(marked[at].request);
      const issuer = rule.signer ? one.request[rule.signer] : undefined;
      // A builder fills its issuer from the signer, which always has a DID.
      const noSigner = rule.signer !== undefined && (typeof issuer !== 'string' || !issuer);
      try {
        if (noSigner) throw new Error('no signer can say this case');
        await check(one, () => play(rule, one.request));
        throughTheFunction.add(name);
      } catch (error) {
        // A case that JavaScript cannot say goes to the core as Python wrote it.
        if (raw === null && !noSigner) throw error;
        // A number JavaScript holds only as a whole number past 64 bits, such
        // as 1e30, cannot be sent at all. Any other failure counts only when
        // the request as JavaScript writes it does not get Python's answer
        // either: then the spelling of a number is why, not the function.
        const unsayable = String(error).includes('WholeNumberError');
        if (!noSigner && !unsayable && (await answersAsPython(one, JSON.stringify(one.request)))) {
          throw error;
        }
        await check(one, () => JSON.parse(core().limitsRules(raw ?? JSON.stringify(one.request))));
      }
    }
    const missing = Object.keys(RULES).filter((name) => name.startsWith(`${part}.`) && !throughTheFunction.has(name));
    // A new seed or key pair is random, so no vector can hold its answer.
    expect(missing).toEqual(RANDOM_ONLY.filter((name) => name.startsWith(`${part}.`)));
  });
});

/** The rules that take their arguments one by one, called by a request. */
const TWO_PROOF_RULES: Record<string, Rule> = {
  ...RULES,
  'pace.verifyEpoch': {
    call: ({ record, endorsements, policy, holderPublicKeys, ...proofs }) =>
      sdk.verifyEpoch(record, endorsements, new sdk.QuorumPolicy(policy.holders, policy.minimum), holderPublicKeys, proofs),
    member: 'reasons',
  },
  'loadAuth.checkLoad': {
    call: ({ policy, tensors, ...rest }) =>
      sdk.checkLoad({
        ...rest,
        policy: new sdk.QuorumPolicy(policy.holders, policy.minimum),
        tensors: tensors.map((t: any) => ({ name: t.name, bytes: new Uint8Array(Buffer.from(t.bytes, 'base64')) })),
      }),
  },
  'census.buildCensus': {
    call: ({ operator, enrollments, publicKeys, ...proofs }) =>
      censusOf(sdk.buildCensus(operator, enrollments, publicKeys, proofs)),
  },
  'census.chainCensus': {
    call: ({ prior, ...rest }) => censusOf(sdk.chainCensus(new sdk.Census(prior), rest)),
  },
};

function censusOf({ census, reasons }: sdk.CensusAnswer): unknown {
  return { census: census && { ...census, commitment: census.commitment }, reasons };
}

describe.each([
  ['post_quantum', 26],
  ['released_5_0_0', 25],
] as const)('pacing.%s vectors', (part, rules) => {
  it('plays every case', async () => {
    const played = new Set<string>();
    for (const one of vector(part).cases) {
      const name = one.request.fn.replace('pacing.', '');
      const rule = TWO_PROOF_RULES[name];
      expect(rule, name).toBeDefined();
      await check(one, () => play(rule, one.request));
      played.add(name);
    }
    expect(played.size).toBe(rules);
  });
});

describe('pacing answers no vector holds', () => {
  it('draws a new seed each time', () => {
    const seed = sdk.newSampleSeed();
    expect(seed).not.toBe(sdk.newSampleSeed());
    expect(sdk.sampleSeedDigest(seed)).toBeTruthy();
  });

  it('draws a new escrow key pair each time', () => {
    expect(sdk.escrowKeypair().privateKey).not.toBe(sdk.escrowKeypair().privateKey);
  });
});
