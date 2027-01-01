/**
 * The guard against the shared vectors at test-vectors/guard-decision, which
 * the Python guard made: the same decision for every case, word for word.
 */
import { createHash } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { describe, expect, test, vi } from 'vitest';

import { AuthorityEpochs } from '../src/authority-epochs';
import { DEFAULT_WEBVH_RECORD, WEBVH_STATES } from '../src/did-webvh';
import {
  CREDENTIAL_META_KEY,
  Guard,
  LIVE_PASS_META_KEY,
  callResource,
  callSpend,
  type Call,
  type Decision,
  type GuardOptions,
} from '../src/guard';
import * as engine from '../src/guard/engine';
import {
  PolicyError,
  authorityRule,
  delegatesAccepted,
  humanDuration,
  parsePolicyText,
  policyFromObject,
  tierOf,
  type Policy,
} from '../src/policy';
import { DEFAULT_REPLAY_STORE_ENTRIES, MemoryReplayStore, ReplayStoreError } from '../src/replay';
import * as spiffeModule from '../src/spiffe';
import { helpFor } from '../src/help';
import { resourceProblem } from '../src/template';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

// The vectors come from the reference with its real defaults.
useRealPostQuantumDefaults();

type Obj = Record<string, any>;

const VECTORS = path.join(__dirname, '..', '..', '..', 'test-vectors');
const read = (...file: string[]): Obj => JSON.parse(fs.readFileSync(path.join(VECTORS, ...file), 'utf8'));

const vector = read('guard-decision', 'vector.json');
const steps = read('guard-decision', 'steps.json');
const cases: Obj[] = vector.cases;
/** AuthorityEpochs wants to know an authority. What it said is set by hand. */
const SOME_AUTHORITY = 'did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG';

/** What the host is asked for in one check, and what it says. */
class Host {
  readonly asked: Record<string, string[]> = {};
  /** The did:webvh versions the SDK told its record to keep. */
  readonly seen: Record<string, string> = {};
  replay: Obj | null = null;

  constructor(private readonly given: Obj) {}

  can(kind: string): boolean {
    return this.given.can.includes(kind);
  }

  get(kind: string, name: string): any {
    if (!this.can(kind)) throw new Error(`${kind} cannot be asked for here`);
    this.asked[kind] ??= [];
    if (!this.asked[kind].includes(name)) this.asked[kind].push(name);
    const answers = this.given.answers[kind] ?? {};
    if (!(name in answers)) throw new Error(`the case has no answer for ${name}`);
    if (answers[name] === null) throw new Error(`${name} could not be fetched`);
    return structuredClone(answers[name]);
  }

  /** The DID whose document or log is at a URL. */
  didAt(url: string): string {
    return `did:web:${new URL(url).host}`;
  }

  checkAndMark(key: string, expiresAtMs: number): boolean {
    this.replay = { key, expiresAtMs };
    if (this.given.store === 'error') throw new Error('the replay store did not answer');
    return this.given.store === 'first';
  }
}

// A did:webvh log is fetched by the SDK itself: hand the case's log over.
const logs: { host?: Host; dids: string[] } = { dids: [] };
vi.mock('../src/safe-fetch', async (original) => ({
  ...((await original()) as object),
  safeFetchBytes: async (url: string) => {
    const did = logs.dids.find((each) => each.endsWith(`:${new URL(url).host}`));
    if (!did || !logs.host) throw new Error(`the case has no log for ${url}`);
    return new TextEncoder().encode(logs.host.get('logs', did).text);
  },
}));

/** Epochs as a server keeps them: what each authority said of each DID. */
class Epochs extends AuthorityEpochs {
  constructor(private readonly answer: (did: string) => Obj) {
    super([SOME_AUTHORITY]);
  }

  override epoch(did: string): number | undefined {
    const said = this.answer(did);
    if (!said.by) return said.epoch ?? undefined;
    const kept = (this as unknown as { highest: Map<string, Map<string, number>> }).highest;
    kept.set(did, new Map(Object.entries(said.by)));
    return super.epoch(did);
  }
}

function guardFor(given: Obj, host: Host, sink: (line: string, decision: Decision) => void = () => {}): Guard {
  const { document, problems } = parsePolicyText(Buffer.from(given.policy, 'utf8'), '<vector>');
  const options: GuardOptions = {
    now: () => new Date(given.now ?? vector.now),
    log: sink,
    replayStore: host,
    didFetch: async (url: string) => host.get('documents', host.didAt(url)),
    statusFetch: async (url: string) => host.get('statusLists', url),
  };
  if (host.can('authority')) {
    options.authoritySource = (did) => {
      const facts = host.get('authority', did);
      if (facts.lastSeenEpoch?.by) facts.lastSeenEpoch = new Epochs(() => facts.lastSeenEpoch).epoch(did) ?? null;
      return facts;
    };
  }
  if (host.can('epochs')) options.epochs = new Epochs((did) => host.get('epochs', did));
  if (host.can('lastPulse')) options.lastPulse = (did) => host.get('lastPulse', did).at ?? undefined;
  if (given.escrowKey) options.escrowKey = given.escrowKey;
  if (given.spiffe) {
    options.spiffe = new spiffeModule.SpiffeBindings(given.spiffe.bindings, { trustDomains: given.spiffe.trustDomains });
  }
  const guard = new Guard(policyFromObject(document, { source: '<vector>', env: {}, problems }), options);
  if (typeof given.revokedList === 'string') {
    (guard as unknown as { revokedList: object }).revokedList = { text: () => given.revokedList };
  }
  return guard;
}

/** A verified credential, in the shape of the core's passport. */
function passportOf(p: Obj | undefined): Obj | null {
  if (!p) return null;
  return {
    sub: p.sub,
    issuer: p.issuer,
    validFrom: p.validFrom,
    validUntil: p.validUntil,
    credentialId: p.credentialId,
    intent: p.intent,
    reputationScore: p.reputationScore ?? null,
    delegationChain: p.delegationChain,
    parentGrantDigest: p.parentGrantDigest ?? null,
    ...(p.keyNamedBy === undefined ? {} : { keyNamedBy: p.keyNamedBy }),
  };
}

async function decide(given: Obj): Promise<Obj> {
  // Nothing is kept from one check to the next.
  DEFAULT_WEBVH_RECORD.clear();
  WEBVH_STATES.clear();
  const host = new Host(given);
  logs.host = host;
  logs.dids = Object.keys(given.answers.logs ?? {});
  for (const did of logs.dids) {
    const version = given.answers.logs[did]?.seen;
    if (version) DEFAULT_WEBVH_RECORD.put(did, version);
  }
  const put = vi.spyOn(DEFAULT_WEBVH_RECORD, 'put').mockImplementation((did, version) => {
    host.seen[did] = version;
  });
  const lines: string[] = [];
  const guard = guardFor(given, host, (line) => lines.push(line));
  const decision = await guard.check(given.credential ?? undefined, given.call as Call);
  put.mockRestore();
  // The help is not in the vector: it comes from the shared table, picked by
  // the check that failed (helpCase) and the signed time when it holds.
  const { helpCase, helpTime } = decision as Decision & { helpCase?: string; helpTime?: string };
  expect(decision.help ?? null, `${given.name}: help`).toBe(
    decision.allowed ? null : (helpFor(decision.reason, decision.detail, helpCase, helpTime) ?? null),
  );
  return {
    decision: {
      allowed: decision.allowed,
      reason: decision.reason ?? null,
      detail: decision.detail ?? null,
      issuer: decision.issuer ?? null,
      ruleId: decision.ruleId ?? null,
      note: decision.note ?? null,
      log: lines.join('\n'),
      code: (decision as { code?: string }).code ?? null,
      passport: passportOf(decision.passport),
    },
    replay: host.replay && {
      key: host.replay.key,
      // The store keeps milliseconds, rounded up.
      expiresAt: Math.floor(host.replay.expiresAtMs - 1) / 1000,
    },
    seen: host.seen,
    asked: host.asked,
  };
}

/** Why this SDK does not give the store the vector's `expiresAt` yet, if it does not. */
const waiting: Obj | undefined = vector.waiting['replay.expiresAt'];
const endWaits: string | undefined = waiting?.languages.includes('typescript') ? waiting.why : undefined;

/** `replay`, without the end when that still waits (it has a test of its own). */
const compared = (replay: Obj | null): Obj | null => (replay && endWaits ? { key: replay.key } : replay);

/** The decision a case wants, without what this SDK's decisions do not have. */
function wanted(given: Obj): Obj {
  const { tier: _tier, ...decision } = given.expect;
  return { decision, replay: compared(given.replay), seen: given.seen, asked: given.asked };
}

const inAnyOrder = (asked: Record<string, string[]>): Obj =>
  Object.fromEntries(Object.entries(asked).sort().map(([kind, names]) => [kind, [...names].sort()]));

const forTypeScript = (given: Obj): boolean => !given.languages || given.languages.includes('typescript');

/** In OWN_WORDS: there, and not compared. */
const SOMETHING = '(something)';

/**
 * Where this SDK says something in words of its own, by case: exactly these
 * members, with exactly these texts. The answer to the call is the vector's.
 */
const OWN_WORDS: Record<string, Obj> = {
  'issuer: not trusted, with a picture in it': {
    detail: null,
    issuer: null,
    log: 'DENY   -  sha256:3316348dbadfb7b1  sha256:6c222e49cb7eaa38  untrusted issuer',
  },
  'call: an action with a tab in it': {
    detail: "intent.action is 'a\tb', called 'read'",
    log: SOMETHING,
  },
  'call: an action with spaces that do not show': {
    detail: "intent.action is 'a\u00a0b\u200bc', called 'read'",
    log: SOMETHING,
  },
  'call: a long action of letters with accents': { log: SOMETHING },
  'call: a long action of pictures': { detail: SOMETHING, log: SOMETHING },
  'call: an action that is 1.0': { detail: "intent.action is 1, called 'read'", log: SOMETHING },
  'call: an action that is a very small number': { detail: "intent.action is 1e-7, called 'read'", log: SOMETHING },
  'call: an action that is more than a double can hold exactly': {
    detail: "intent.action is 9007199254740992, called 'read'",
    log: SOMETHING,
  },
  'seal: the last pulse could not be asked': {
    reason: 'intent not fresh',
    detail: null,
    issuer: SOMETHING,
    passport: SOMETHING,
  },
};

function sayInOwnWords(name: string, got: Obj, want: Obj): void {
  for (const [member, text] of Object.entries(OWN_WORDS[name] ?? {})) {
    want.decision[member] = text;
    if (text !== SOMETHING) continue;
    expect(got.decision[member], member).toBeTruthy();
    got.decision[member] = SOMETHING;
  }
}

describe('the guard decides as the vector says', () => {
  for (const given of cases) {
    if (!forTypeScript(given)) {
      test.skip(`${given.name} (${given.why})`, () => {});
      continue;
    }
    test(given.name, async () => {
      const got = await decide(given);
      const want = wanted(given);
      if (given.freeNote) {
        for (const each of [got, want]) {
          delete each.decision.note;
          delete each.decision.log;
        }
      }
      sayInOwnWords(given.name, got, want);
      expect({ ...got, replay: compared(got.replay), asked: inAnyOrder(got.asked) }).toEqual({ ...want, asked: inAnyOrder(want.asked) });
    });
  }

  test('every case with words of its own is there', () => {
    const names = new Set(cases.map((given) => given.name));
    expect(Object.keys(OWN_WORDS).filter((name) => !names.has(name))).toEqual([]);
  });

  test('the fixed reasons and details are the same', () => {
    expect([...engine.REASONS]).toEqual(vector.reasons);
    const own = Object.entries(engine).filter(([name]) => name.startsWith('DETAIL_')).map(([, text]) => text);
    const spiffe = Object.entries(spiffeModule).filter(([name]) => name.startsWith('DETAIL_')).map(([, text]) => text);
    const elsewhere = Object.keys(vector.detailsElsewhere);
    expect([...own, ...spiffe].sort()).toEqual(vector.details.filter((text: string) => !elsewhere.includes(text)).sort());
  });
});

describe('a used credential is remembered long enough for every guard on one store', () => {
  for (const given of cases.filter((each) => each.replay && forTypeScript(each))) {
    test.skipIf(endWaits)(endWaits ? `${given.name} (${endWaits})` : given.name, async () => {
      expect((await decide(given)).replay).toEqual(given.replay);
    });
  }
});

describe('a guard is made, or not, as the vector says', () => {
  for (const given of vector.start as Obj[]) {
    if (!forTypeScript(given)) {
      test.skip(`${given.name} (${given.why})`, () => {});
      continue;
    }
    test(given.name, () => {
      const make = () => guardFor({ ...given, answers: {}, revokedList: null }, new Host({ ...given, answers: {} }));
      if (given.error === null) {
        expect(make()).toBeInstanceOf(Guard);
        return;
      }
      let said = '';
      try {
        make();
      } catch (error) {
        expect(error).toBeInstanceOf(PolicyError);
        said = (error as Error).message;
      }
      expect(said).toBe(given.error);
    });
  }
});

describe('the rounds of steps.json', () => {
  const named = new Map(cases.map((given) => [given.name, given]));
  for (const { case: name, rounds } of steps.cases as Obj[]) {
    const given = named.get(name)!;
    if (!forTypeScript(given)) {
      test.skip(`${name} (${given.why})`, () => {});
      continue;
    }
    test(name, async () => {
      const last = rounds[rounds.length - 1];
      const asked: Record<string, string[]> = {};
      for (const { reply } of rounds) {
        for (const [kind, names] of Object.entries(reply.fetch ?? {})) {
          asked[kind] = [...(asked[kind] ?? []), ...(names as string[])];
        }
      }
      const ends =
        last.reply.next === 'done'
          ? { first: last.reply.decision }
          : { first: last.reply.ifFirst, used: last.reply.ifUsed, error: last.reply.ifFailed };
      for (const [store, decision] of Object.entries(ends) as Array<[string, Obj]>) {
        const got = await decide({ ...given, answers: last.answers, store });
        const want: Obj = wanted({ ...given, expect: decision, replay: last.reply.replay ?? null, seen: last.reply.seen, asked });
        // The host knows the store's own error, so the note is in its words.
        for (const each of given.freeNote || store === 'error' ? [got, want] : []) {
          delete each.decision.note;
          delete each.decision.log;
        }
        expect({ ...got, replay: compared(got.replay), asked: inAnyOrder(got.asked) }).toEqual({ ...want, asked: inAnyOrder(want.asked) });
      }
    });
  }
});

/** The whole policy as a document, with every default filled in. */
function effectiveOf(p: Policy): Obj {
  const vitals = p.heartbeat.vitalsService;
  const tier = (name: string): Obj => {
    const t = tierOf(p, name);
    return {
      statusMaxAge: humanDuration(t.statusMaxAge),
      requireSession: t.requireSession,
      trustThreshold: t.trustThreshold,
      authority: { ...authorityRule(t) },
      intentSealMaxAge: t.intentSealMaxAge === undefined ? null : humanDuration(t.intentSealMaxAge),
    };
  };
  const rules = [...p.rules.byDid].map(([did, allow]) => ({
    did,
    allow: allow.map((r) => ({
      id: r.id,
      action: r.action,
      target: r.target,
      resource: r.resource,
      ...(r.tier ? { tier: r.tier } : {}),
    })),
  }));
  return {
    version: p.version,
    ...(p.target === undefined ? {} : { target: p.target }),
    trust: {
      issuers: p.trust.issuers,
      keys: Object.fromEntries(
        [...p.trust.keys].map(([did, key]) => [did, key.mldsa || key.slhdsa128 ? { ...key } : key.ed25519]),
      ),
      roots: p.trust.roots,
      acceptDelegates: delegatesAccepted(p.trust),
      allowAnyIssuer: p.trust.allowAnyIssuer,
    },
    credential: {
      maxLifetime: humanDuration(p.credential.maxLifetime),
      maxPresentationLifetime: humanDuration(p.credential.maxPresentationLifetime),
      clockSkew: humanDuration(p.credential.clockSkew),
      requirePostQuantum: p.credential.requirePostQuantum,
      ...(p.credential.requireSuites.length > 0 ? { requireSuites: p.credential.requireSuites } : {}),
      maxBytes: p.credential.maxBytes,
    },
    checks: { ...p.checks },
    ...(rules.length > 0 ? { rules } : {}),
    freshness: {
      defaultTier: p.freshness.defaultTier,
      authorityEpochMaxStep: p.freshness.authorityEpochMaxStep,
      tiers: { routine: tier('routine'), sensitive: tier('sensitive'), critical: tier('critical') },
    },
    network: {
      ...p.network,
      replayStore: p.network.replayStore === 'memory' ? 'memory' : '<url>',
      fetchBudget: humanDuration(p.network.fetchBudget),
      maxPendingPerHost: p.network.maxPendingPerHost ?? Math.max(1, Math.floor(p.network.workers / 2)),
    },
    heartbeat: {
      vitals: p.heartbeat.vitals,
      quorum: p.heartbeat.quorum,
      client: {
        ...(p.heartbeat.client.vitals ? { vitals: p.heartbeat.client.vitals } : {}),
        interval: humanDuration(p.heartbeat.client.interval),
      },
      ...(vitals && {
        vitalsService: {
          ...vitals,
          interval: humanDuration(vitals.interval),
          livePassValidity: humanDuration(vitals.livePassValidity),
          maxTtl: humanDuration(vitals.maxTtl),
          maxRequestAge: humanDuration(vitals.maxRequestAge),
        },
      }),
    },
    signing: {
      ...p.signing,
      defaultValidity: humanDuration(p.signing.defaultValidity),
      maxValidity: humanDuration(p.signing.maxValidity),
    },
    robotics: { ...p.robotics },
  };
}

describe('a policy with its defaults filled in', () => {
  for (const given of read('policy-rules', 'effective.json').cases as Obj[]) {
    test(given.name, () => {
      const { document, problems } = parsePolicyText(Buffer.from(given.policy, 'utf8'), '<vector>');
      const env = given.replayStoreEnv === null ? {} : { VOUCH_REPLAY_STORE: given.replayStoreEnv };
      const got = effectiveOf(policyFromObject(document, { source: '<vector>', env, problems }));
      const want = structuredClone(given.effective);
      // This SDK does not tell a list with no rules from no list.
      if (want.rules?.length === 0) delete want.rules;
      expect(got).toEqual(want);
    });
  }
});

describe('the replay store in memory', () => {
  const vector = read('replay-store', 'cases.json');

  function ask(store: MemoryReplayStore, question: Obj): string {
    try {
      // The guard rounds the end up to the next millisecond.
      const until = Math.floor(question.expiresAt * 1000) + 1;
      return store.checkAndMark(question.key, until, question.now * 1000) ? 'first' : 'used';
    } catch (error) {
      expect(error).toBeInstanceOf(ReplayStoreError);
      return 'error';
    }
  }

  for (const given of vector.cases as Obj[]) {
    if (!forTypeScript(given)) {
      test.skip(`${given.name} (${given.why})`, () => {});
      continue;
    }
    test(given.name, () => {
      const store = new MemoryReplayStore({ maxEntries: given.entries });
      expect(given.steps.map((step: Obj) => ask(store, step))).toEqual(given.steps.map((step: Obj) => step.says));
    });
  }

  for (const given of vector.together as Obj[]) {
    test(given.name, async () => {
      const store = new MemoryReplayStore({ maxEntries: given.entries });
      const said = await Promise.all(
        Array.from({ length: given.callers }, async (_, n) => {
          await Promise.resolve();
          const key = createHash('sha256').update(`together ${n % given.keys}`).digest('hex');
          return ask(store, { key, expiresAt: given.expiresAt, now: given.now });
        }),
      );
      const count = (answer: string) => said.filter((each) => each === answer).length;
      expect({ first: count('first'), used: count('used'), error: count('error') }).toEqual(given.says);
    });
  }

  test('it holds as many keys as the vector says when nobody says', () => {
    expect(DEFAULT_REPLAY_STORE_ENTRIES).toBe(vector.defaultEntries);
  });
});

/**
 * An MCP tools/call as the guarded server reads it (packages/vouch-mcp-ts), with
 * the parts of this SDK that server is made of.
 */
function readToolCall(given: Obj): Obj {
  const { name, arguments: sent, _meta: meta } = JSON.parse(given.params);
  const there = (value: unknown) => value !== undefined && value !== null && value !== '';
  const { credential: argument, ...asSent } = (sent ?? {}) as Obj;
  const defaults = Object.fromEntries(Object.entries(given.schemaDefaults).filter(([, value]) => value !== null));
  const args = { ...defaults, ...asSent };
  const credential = [meta?.[CREDENTIAL_META_KEY], argument].find(there) ?? null;
  const call: Obj = { action: name, resource: null };
  // As packages/vouch-mcp-ts does: the arguments' digest, and the resource
  // when the tool gives one and it is short plain text.
  call.logResource = null;
  call.logArgs = engine.argsDigest(asSent);
  try {
    call.resource = callResource(args, given.resource ?? undefined);
    const plain = engine.shortResource(call.resource) !== undefined;
    if (given.resource !== null && plain) call.logResource = call.resource;
    const text = given.resource === null ? callResource(asSent) : call.resource;
    if (text !== call.resource) call.resourceAsSent = text;
  } catch (error) {
    call.resourceError = resourceProblem(error);
    // As the guard does: a call it cannot read is refused, whatever it says.
    const whole = error instanceof Error && /range every language reads|64-bit range/.test(error.message);
    if (!call.resourceError.startsWith('TemplateError') || whole) return { refused: true };
  }
  const spends = callSpend(args, given.amount ?? undefined);
  if (spends !== undefined) call.amount = Number.isNaN(spends) ? 'not a number' : spends;
  if (there(meta?.[LIVE_PASS_META_KEY])) call.livePass = meta[LIVE_PASS_META_KEY];
  return {
    credential: credential === null || typeof credential === 'string' ? credential : JSON.stringify(credential),
    call,
    arguments: args,
  };
}

describe('an MCP tools/call', () => {
  for (const given of read('resource-template', 'tool-call.json').cases as Obj[]) {
    if (!forTypeScript(given)) {
      test.skip(`${given.name} (${given.why})`, () => {});
      continue;
    }
    test(given.name, () => {
      // Through JSON, as a request is, so that minus zero is zero.
      expect(JSON.parse(JSON.stringify(readToolCall(given)))).toEqual(JSON.parse(JSON.stringify(given.expect)));
    });
  }
});
