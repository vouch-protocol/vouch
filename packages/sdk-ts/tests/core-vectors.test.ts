/**
 * The shared vectors the Rust core is held to, run in TypeScript through the
 * paths this SDK uses: the verifier decision (test-vectors/verify-decision),
 * issuance (test-vectors/issuance) and LivePass trust decay
 * (test-vectors/trust_entropy).
 *
 * Each decision case runs twice: through the core call the verifier makes,
 * and, where the request maps onto the public API, through `Verifier.verify`
 * itself with its fetchers answering from the case (nothing goes to the
 * network). Issuance runs through the core and, for the cases a `Signer`
 * can express, through `Signer.sign` with the clock set to the case's time.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { vi } from 'vitest';

import { core } from '../src/core';
import { didWebToUrl } from '../src/did-resolve';
import { codeFor } from '../src/help';
import { MISSING_MLDSA_KEY, Verifier, type VerifyOptions } from '../src/verifier';
import { Signer } from '../src/signer';
import { INVALID_VALID_SECONDS } from '../src/lifetime';

const CORE_INVALID_VALID_SECONDS = 'valid_seconds must be a whole number of seconds greater than zero';
import { evaluateTrust } from '../src/live-pass';
import type { ReplayStore } from '../src/replay';

const VECTORS = path.join(__dirname, '..', '..', '..', 'test-vectors');
const load = (rel: string) => JSON.parse(fs.readFileSync(path.join(VECTORS, rel), 'utf-8'));

type Obj = Record<string, unknown>;

// ---------------------------------------------------------------------------
// verify-decision
// ---------------------------------------------------------------------------

interface DecisionCase {
  name: string;
  request: Obj;
  expect: Obj;
}

const DECISION = load('verify-decision/vector.json') as { cases: DecisionCase[] };

function comparable(passport: Obj | null | undefined): Obj | null {
  if (!passport) return null;
  return {
    sub: passport.sub,
    issuer: passport.issuer,
    validFrom: passport.validFrom,
    validUntil: passport.validUntil,
    credentialId: passport.credentialId,
    intent: passport.intent,
    reputationScore: passport.reputationScore ?? null,
    delegationChain: passport.delegationChain,
    parentGrantDigest: passport.parentGrantDigest ?? null,
  };
}

describe('verify-decision vector, through the core', () => {
  test('the vector is the full one', () => {
    expect(DECISION.cases.length).toBeGreaterThan(100);
  });
  for (const c of DECISION.cases) {
    test(c.name, () => {
      let got: Obj;
      try {
        got = JSON.parse(core().verifyDecision(JSON.stringify(c.request)));
      } catch (error) {
        const message = (error as Error).message;
        expect(c.expect.error, `threw ${message}`).toBeDefined();
        if (c.expect.error === 'missing_mldsa_key') expect(message).toContain('missing_mldsa_key');
        else expect(message).not.toContain('missing_mldsa_key');
        return;
      }
      expect(c.expect.error, 'expected an error').toBeUndefined();
      expect(got.valid).toBe(c.expect.valid);
      expect(got.reason).toBe(c.expect.reason);
      expect(got.cause).toBe(c.expect.cause);
      expect(got.windowTime).toBe(c.expect.windowTime);
      expect(got.passport).toEqual(c.expect.passport);
      const replay = got.replay as Obj | null;
      const want = c.expect.replay as Obj | null;
      if (want === null) expect(replay).toBeNull();
      else {
        expect(replay!.key).toBe(want.key);
        expect(replay!.singleUse).toBe(want.singleUse);
        expect(replay!.expiresAt).toBe(want.expiresAt);
      }
    });
  }
});

describe('what the published 4.3.0 packages issued', () => {
  const COMPAT = load<{ cases: DecisionCase[] }>('compat-4.3.0/vector.json');
  test('three producers, sixteen cases each, and the 4.4 answer of each case 5.0 answers otherwise', () => {
    // Where 5.0 answers otherwise than 4.4, the next case asks again with
    // requirePostQuantum false and gets the answer 4.4 gave.
    expect(COMPAT.cases.length).toBe(87);
  });
  for (const c of COMPAT.cases) {
    test(c.name, () => {
      const got = JSON.parse(core().verifyDecision(JSON.stringify(c.request))) as Obj;
      expect([got.valid, got.reason, got.cause]).toEqual([c.expect.valid, c.expect.reason, c.expect.cause]);
    });
  }
});

/** The cases the public API can express (keys pinned as JWK text, did:webvh logs and
 * the reference's Verifier-object settings have no `Verifier.verify` option). */
function apiCase(c: DecisionCase): boolean {
  const r = c.request;
  if (r.trustedKeys !== undefined || r.requireTrustedIssuer !== undefined) return false;
  if (r.didLogs !== undefined || r.didLogsB64 !== undefined || r.logNow !== undefined) return false;
  if (typeof r.credential === 'string') return false;
  const docs = (r.documents ?? {}) as Obj;
  return Object.keys(docs).every((did) => did.startsWith('did:web:'));
}

function spyStore(): { store: ReplayStore; marked: Array<[string, number]> } {
  const marked: Array<[string, number]> = [];
  return {
    marked,
    store: {
      checkAndMark: async (key: string, expiresAt: number) => {
        marked.push([key, expiresAt]);
        return true;
      },
    } as ReplayStore,
  };
}

/**
 * The case right on the end. With a replay store, the time the check took
 * counts after the store answers, so the answer there is no (a known limit,
 * kept on purpose). It is the core's decision without a store.
 */
const ON_THE_END = 'now past validUntil by less than a microsecond';

describe('verify-decision vector, through Verifier.verify', () => {
  const cases = DECISION.cases.filter(apiCase);
  test('most cases map onto the public API', () => {
    expect(cases.length).toBeGreaterThan(90);
  });
  for (const c of cases) {
    test(c.name, async () => {
      const r = c.request;
      const docs = (r.documents ?? {}) as Record<string, Obj>;
      const byUrl = new Map(Object.entries(docs).map(([did, doc]) => [didWebToUrl(did), doc]));
      const lists = (r.statusLists ?? {}) as Record<string, Obj>;
      const resolved = (r.resolvedKeys ?? {}) as Record<string, string | null>;
      const mlKeys = (r.mldsaKeys ?? {}) as Record<string, string>;
      const { store, marked } = spyStore();
      const options: VerifyOptions = {
        now: r.now as string,
        allowDidResolution: true,
        fetchDidDocument: async (url: string) => {
          const doc = byUrl.get(url);
          if (!doc) throw new Error('not in the case');
          return doc;
        },
        fetchDidLog: async () => {
          throw new Error('not in the case');
        },
        fetchStatusList: async (url: string) => {
          if (!(url in lists)) throw new Error('not in the case');
          return lists[url];
        },
        replayStore: c.name === ON_THE_END ? false : store,
      };
      // The vector is the core's decision, which leaves issuer trust to the host.
      options.requirePinnedDidKey = false;
      if (r.resolvedKeys !== undefined) options.keyResolver = (did: string) => resolved[did] ?? null;
      if (r.mldsaKeys !== undefined) options.mldsaKeyResolver = (did: string) => mlKeys[did] ?? null;
      if (r.trustedRoots !== undefined) options.trustedRoot = r.trustedRoots as string[];
      if (r.mldsaPublicKey !== undefined) options.mldsaPublicKey = r.mldsaPublicKey as string;
      if (r.slhdsa128PublicKey !== undefined) options.slhdsa128PublicKey = r.slhdsa128PublicKey as string;
      if (r.requireSuites !== undefined) options.requireSuites = r.requireSuites as string[];
      if (r.requirePostQuantum !== undefined) options.requirePostQuantum = r.requirePostQuantum as boolean;
      if (r.expectedResource !== undefined) options.expectedResource = r.expectedResource as string;
      if (r.checkStatus !== undefined) options.checkStatus = r.checkStatus as boolean;
      if (r.maxDepth !== undefined) options.maxDepth = r.maxDepth as number;
      if (r.maxReplayWindowSeconds !== undefined) options.maxReplayWindowSeconds = r.maxReplayWindowSeconds as number;
      const skew = (r.clockSkewSeconds as number | undefined) ?? 30;

      let result;
      try {
        result = await Verifier.verify(r.credential as Obj, r.publicKey as string | undefined, skew, options);
      } catch (error) {
        // A setting the reference raised on is an error here too.
        expect(c.expect.error, `threw ${(error as Error).message}`).toBe('invalid_request');
        return;
      }
      if (c.expect.error === 'missing_mldsa_key') {
        expect(result.reason).toBe(MISSING_MLDSA_KEY);
        return;
      }
      expect(c.expect.error, `answered ${JSON.stringify(result.reason)}`).toBeUndefined();
      expect(result.valid).toBe(c.expect.valid);
      expect(result.reason ?? null).toBe(c.expect.reason);
      expect(result.code).toBe(codeFor(c.expect.reason));
      expect(comparable(result.passport as unknown as Obj)).toEqual(c.expect.passport);
      const replay = c.expect.replay as Obj | null;
      if (c.name === ON_THE_END) {
        expect(marked).toEqual([]);
        const stored = await Verifier.verify(r.credential as Obj, r.publicKey as string | undefined, skew, {
          ...options,
          replayStore: store,
        });
        expect([stored.valid, stored.reason]).toEqual([false, 'the credential expired']);
      } else if (replay && replay.singleUse) {
        expect(marked.map(([key]) => key)).toEqual([replay.key]);
        expect(marked[0][1]).toBe(Math.floor((replay.expiresAt as number) * 1000) + 1);
      } else {
        expect(marked).toEqual([]);
      }
    });
  }
});

// ---------------------------------------------------------------------------
// issuance
// ---------------------------------------------------------------------------

interface IssueCase {
  name: string;
  request: Obj;
  expect: { credential?: Obj; error?: string };
}

const ISSUANCE = load('issuance/vector.json') as { cases: IssueCase[] };

function withoutMlProofValue(cred: Obj): Obj {
  const copy = JSON.parse(JSON.stringify(cred)) as Obj;
  if (Array.isArray(copy.proof)) {
    for (const p of copy.proof as Obj[]) if (p.cryptosuite === 'mldsa44-jcs-2024') delete p.proofValue;
  }
  return copy;
}

// JavaScript writes 60.0 as 60, so a whole float cannot reach the core from
// here as a float (the WASM smoke test skips it for the same reason).
const NOT_FROM_JS = new Set(['validSeconds whole float is refused']);

describe('parent checks, through the core', () => {
  const checks = (ISSUANCE as unknown as { parentChecks: Array<{ name: string; request: Obj; expect: Obj }> }).parentChecks;
  test('there are enough of them', () => expect(checks.length).toBeGreaterThan(30));
  for (const c of checks) {
    test(c.name, () => {
      expect(JSON.parse(core().checkParentGrants(JSON.stringify(c.request)))).toEqual(c.expect);
    });
  }
});

describe('issuance vector, through the core', () => {
  for (const c of ISSUANCE.cases.filter((x) => !NOT_FROM_JS.has(x.name))) {
    test(c.name, () => {
      let got: Obj;
      try {
        got = JSON.parse(core().issueCredential(JSON.stringify(c.request)));
      } catch (error) {
        expect(c.expect.error, `refused ${(error as Error).message}`).toBeDefined();
        expect((error as Error).message.replace(/^json error: /, '')).toBe(c.expect.error);
        return;
      }
      expect(c.expect.error, 'signed, expected a refusal').toBeUndefined();
      if (c.request.postQuantum === true) {
        // ML-DSA-44 signing is randomized: everything but its proofValue is fixed.
        expect(withoutMlProofValue(got)).toEqual(withoutMlProofValue(c.expect.credential!));
      } else {
        expect(got).toEqual(c.expect.credential);
      }
    });
  }
});

function signerFor(seedB64: string, did: string): Signer {
  const seed = Buffer.from(seedB64, 'base64');
  const priv = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
    format: 'der',
    type: 'pkcs8',
  });
  return new Signer({ privateKey: priv.export({ format: 'jwk' }) as never, did });
}

/** The cases a Signer can express: its own key and #key-1 method, a Date window, no status. */
function signerCase(c: IssueCase): boolean {
  const r = c.request;
  if (r.postQuantum === true || r.prepare === true || NOT_FROM_JS.has(c.name)) return false;
  if (r.verificationMethod !== undefined || r.credentialStatus !== undefined) return false;
  if (typeof r.ed25519Seed !== 'string' || typeof r.issuer !== 'string' || !(r.issuer as string).startsWith('did:')) return false;
  if (typeof r.now !== 'string' || Number.isNaN(Date.parse(r.now as string))) return false;
  if (r.validFrom !== undefined && (typeof r.validFrom !== 'string' || Number.isNaN(Date.parse(r.validFrom)))) return false;
  if (r.validSeconds !== undefined && (typeof r.validSeconds !== 'number' || !Number.isInteger(r.validSeconds))) return false;
  if (r.reputationScore !== undefined && typeof r.reputationScore !== 'number') return false;
  if (r.credentialId === undefined) return false; // otherwise random
  // A did:key issuer must be the seed's own key for Signer and core alike.
  return true;
}

describe('issuance vector, through Signer.sign', () => {
  const cases = ISSUANCE.cases.filter(signerCase);
  test('the cases a Signer can express are covered', () => {
    expect(cases.length).toBeGreaterThan(10);
  });
  afterEach(() => {
    vi.useRealTimers();
  });
  for (const c of cases) {
    test(c.name, async () => {
      const r = c.request;
      vi.useFakeTimers();
      vi.setSystemTime(new Date(r.now as string));
      const signer = signerFor(r.ed25519Seed as string, r.issuer as string);
      const opts: Obj = { intent: r.intent, credentialId: r.credentialId };
      if (r.validFrom !== undefined) opts.validFrom = new Date(r.validFrom as string);
      if (r.validSeconds !== undefined) opts.validSeconds = r.validSeconds;
      if (r.reputationScore !== undefined) opts.reputationScore = r.reputationScore;
      if (r.parentCredential !== undefined) opts.parentCredential = r.parentCredential;
      if (r.delegationChain !== undefined) opts.delegationChain = r.delegationChain;
      if (r.documents !== undefined) opts.documents = r.documents;
      const ed = (r.resolvedKeys ?? {}) as Obj;
      const ml = (r.mldsaKeys ?? {}) as Obj;
      opts.keyResolver = (did: string) => ({ ed25519: ed[did], mldsa: ml[did] });
      let got: unknown;
      try {
        got = await signer.sign(opts as never);
      } catch (error) {
        expect(c.expect.error, `refused ${(error as Error).message}`).toBeDefined();
        // The SDK names its own option (validSeconds) where the reference
        // names its argument (valid_seconds).
        const want = c.expect.error === CORE_INVALID_VALID_SECONDS ? INVALID_VALID_SECONDS : c.expect.error;
        expect((error as Error).message).toBe(want);
        return;
      }
      expect(c.expect.error, 'signed, expected a refusal').toBeUndefined();
      expect(got).toEqual(c.expect.credential);
    });
  }
});

// ---------------------------------------------------------------------------
// trust_entropy
// ---------------------------------------------------------------------------

describe('trust_entropy vector, through evaluateTrust', () => {
  const v = load('trust_entropy/vector.json') as {
    pinned: { now: string };
    cases: Array<{ name: string; function: string; input: Obj; expected: Obj }>;
  };
  const cases = v.cases.filter((c) => c.function === 'compute_trust_at' || c.function === 'evaluate_trust');
  test('both trust functions are covered', () => {
    expect(cases.length).toBeGreaterThanOrEqual(8);
  });
  for (const c of cases) {
    test(c.name, () => {
      const at = (c.input.at_time as string | undefined) ?? v.pinned.now;
      const threshold = (c.input.threshold as number | undefined) ?? 0;
      const got = evaluateTrust(c.input.live_pass, threshold, at);
      expect(got.trust).toBeCloseTo(c.expected.trust as number, 15);
      if (c.function === 'evaluate_trust') {
        expect(got.passed).toBe(c.expected.passed);
        expect(got.threshold).toBe(c.expected.threshold);
        expect(got.elapsedSeconds).toBe(c.expected.elapsed_seconds);
        expect(got.initialTrust).toBe(c.expected.initial_trust);
        expect(got.decayLambda).toBe(c.expected.decay_lambda);
      }
    });
  }
  test('a live pass that is not a LivePass is refused', () => {
    expect(() => evaluateTrust({ type: ['VerifiableCredential'] }, 0.5, v.pinned.now)).toThrow(/LivePass/);
    expect(() => evaluateTrust({}, -1, v.pinned.now)).toThrow(/threshold/);
  });
});
