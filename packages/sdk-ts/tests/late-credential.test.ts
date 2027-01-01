/**
 * A credential that ends while it is being checked is refused
 * (tests/test_late_credential.py is the reference).
 *
 * A check may fetch a DID document, a did:webvh log or a status list, or ask
 * an authority, and that takes time. Every test here moves a fake clock
 * forward while something is looked up, past the end of a credential that was
 * already used once, and then expects a refusal. Nothing touches the network.
 */

import * as crypto from 'crypto';

import { vi } from 'vitest';

import {
  AgentIdentity,
  Guard,
  MemoryReplayStore,
  StatusList,
  SpiffeBindings,
  Verifier,
  buildProof,
  buildStatusListCredential,
  buildStatusListEntry,
  authorityStateDigest,
  encodeEd25519Public,
  enrollDevice,
  issueBinding,
  policyFromObject,
  signAuthorityState,
  verify,
  verifyDelegatedChain,
  type ReplayStore,
} from '../src';
import { attachSignature, ed25519RawPublicKey, hashData } from '../src/data-integrity';
import { chainLinks } from '../src/grant-chain';
import { rememberOnce, statusEnds, statusRefusal } from '../src/verifier';
import { ASSERTION_SEED, basic, privateKey } from './did-webvh-helpers';
import { newEd25519KeyPair } from '../src/ed25519-key';

type Obj = Record<string, unknown>;

const TARGET = 'files';
const ALL = [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }];
const CALL = { action: 'read', resource: 'reports/q3' };
const INTENT = { ...CALL, target: TARGET };
const LATE = 'the credential ended while it was being checked';
const EXPIRED = 'the credential expired';
const LIFE = 300;
const SKEW = 30;
// A live pass gets at most 5 seconds of the guard's clock allowance.
const LIVE_PASS_SKEW = 5;
/** Two seconds before and one second after the last moment the credential counts. */
const BEFORE = LIFE + SKEW - 2;
const AFTER = LIFE + SKEW + 1;
// Past the time every replay store keeps a key: the credential's end plus the
// largest clock skew any verifier may allow (120 seconds). A store has let go
// of the key by then, so only the check after it answers can refuse.
const FORGOTTEN = LIFE + 120 + 1;

const START = Math.floor(Date.now() / 1000) * 1000;
const at = (seconds: number): Date => new Date(START + seconds * 1000);
const iso = (d: Date): string => d.toISOString().replace(/\.\d{3}Z$/, 'Z');

// The computer's clock, which only moves when told to.
beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(at(0));
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

/** Moves the clock to `to` seconds when it is asked, then answers. */
function slow<T>(answer: (...args: never[]) => T) {
  const ask = Object.assign(
    (...args: unknown[]): T => {
      ask.asked += 1;
      if (ask.to !== undefined) vi.setSystemTime(at(ask.to));
      return (answer as (...a: unknown[]) => T)(...args);
    },
    { to: undefined as number | undefined, asked: 0 },
  );
  return ask;
}

interface Key {
  did: string;
  method: string;
  priv: crypto.KeyObject;
  multikey: string;
}

function newKey(did?: string): Key {
  const { privateKey, publicKey } = newEd25519KeyPair();
  const multikey = encodeEd25519Public(ed25519RawPublicKey(publicKey)!);
  const name = did ?? `did:key:${multikey}`;
  return { did: name, method: did ? `${did}#key-1` : `${name}#${multikey}`, priv: privateKey, multikey };
}

const document = (key: Key): Obj => ({
  id: key.did,
  verificationMethod: [{ id: key.method, type: 'Multikey', controller: key.did, publicKeyMultibase: key.multikey }],
  assertionMethod: [key.method],
});

function signed(key: Key, seconds = LIFE, intent: Obj = INTENT): Obj {
  const body: Obj = {
    '@context': ['https://www.w3.org/ns/credentials/v2', 'https://vouch-protocol.com/contexts/v1'],
    id: `urn:uuid:${crypto.randomUUID()}`,
    type: ['VerifiableCredential', 'VouchCredential'],
    issuer: key.did,
    validFrom: iso(at(0)),
    validUntil: iso(at(seconds)),
    credentialSubject: { id: key.did, vouchVersion: '1.0', intent },
  };
  return { ...body, proof: buildProof(body, { privateKey: key.priv, verificationMethod: key.method, created: at(0) }) };
}

/**
 * The answers for a first use, for the same credential again with the slow
 * look-up running past its end, and for it again afterwards.
 */
async function twice<T>(
  check: () => Promise<T>,
  look: { to?: number; asked: number },
  to: number = AFTER,
): Promise<[T, T, T]> {
  const first = await check();
  vi.setSystemTime(at(BEFORE));
  const asked = look.asked;
  look.to = to;
  const during = await check();
  expect(look.asked).toBeGreaterThan(asked);
  look.to = undefined;
  vi.setSystemTime(at(to));
  return [first, during, await check()];
}

function guard(trust: Obj, options: ConstructorParameters<typeof Guard>[1] = {}, extra: Obj = {}) {
  const policy = policyFromObject(
    { version: 1, target: TARGET, trust, checks: { revocation: false }, rules: ALL, ...extra },
    { env: {} },
  );
  return new Guard(policy, { replayStore: new MemoryReplayStore(), log: false, now: () => new Date(), ...options });
}

async function secondUseRefused(
  g: Guard,
  credential: unknown,
  look: { to?: number; asked: number },
  call: Obj = {},
  to: number = AFTER,
) {
  const [first, during, after] = await twice(() => g.check(credential, { ...CALL, ...call } as never), look, to);
  expect(first.allowed).toBe(true);
  expect([during.allowed, during.reason, during.note]).toEqual([false, 'credential did not verify', LATE]);
  expect(after.allowed).toBe(false);
}

/**
 * A root that granted an agent its calls, the agent's call, and the status
 * list (valid `listSeconds`, 30 days by default).
 */
function company(extra: Obj = {}, listSeconds?: number) {
  const [root, agent] = [newKey(), newKey()];
  const url = 'https://company.example/status/agents';
  const list = new StatusList({ statusListId: url, statusPurpose: 'revocation' });
  const sign = (body: Obj, key: Key): Obj => {
    const { proof: _, ...rest } = body;
    void _;
    return { ...rest, proof: buildProof(rest, { privateKey: key.priv, verificationMethod: key.method, created: at(0) }) };
  };
  const grant = sign(
    {
      ...signed(root, 3600, { ...INTENT, delegatee: agent.did, ...extra }),
      credentialStatus: buildStatusListEntry({ statusListCredential: url, statusListIndex: 3 }),
    },
    root,
  );
  const published = buildStatusListCredential({
    issuerDid: root.did,
    statusList: list,
    validFrom: at(0),
    ...(listSeconds !== undefined && { validSeconds: listSeconds }),
  });
  // A new call under the same grant, each time it is asked for.
  const again = (): Obj => {
    const call = signed(agent);
    (call.credentialSubject as Obj).delegationChain = chainLinks([grant], INTENT);
    return sign(call, agent);
  };
  return { root, agent, credential: again(), again, list: sign(published as unknown as Obj, root) };
}

describe('the guard', () => {
  test('when the DID document is slow', async () => {
    const agent = newKey('did:web:agent.example');
    const fetch = slow(() => document(agent));
    await secondUseRefused(guard({ issuers: [agent.did] }, { didFetch: async (url) => fetch(url) }), signed(agent), fetch);
  });

  test('when the authority is slow', async () => {
    const agent = newKey();
    const source = slow(() => ({ lastSeenEpoch: 1 }));
    const g = guard({ issuers: [agent.did] }, { authoritySource: async () => source() as never });
    await secondUseRefused(g, signed(agent), source);
  });

  test('when the last pulse is slow', async () => {
    const agent = newKey();
    // Asked only on a tier with a seal age, where a late call is not fresh.
    const pulse = slow(() => undefined);
    const g = guard(
      { issuers: [agent.did] },
      { lastPulse: () => pulse() },
      { freshness: { tiers: { critical: { intentSealMaxAge: '60s' } } } },
    );
    vi.setSystemTime(at(BEFORE));
    pulse.to = AFTER;
    expect((await g.check(signed(agent), { ...CALL, tier: 'critical' })).allowed).toBe(false);
  });

  test('when the store is slow', async () => {
    const agent = newKey();
    // A shared store reads its own clock, and lets go of a key once it ended.
    const inner = new MemoryReplayStore();
    const mark = slow((key: string, until: number) => inner.checkAndMark(key, until, Date.now()));
    const store: ReplayStore = { checkAndMark: async (key, until) => mark(key, until) };
    const g = guard({ issuers: [agent.did] }, { replayStore: store });
    // The store still holds the key just past the end: a second use is a replay.
    const credential = signed(agent);
    const [one, two] = await twice(() => g.check(credential, CALL), mark);
    expect(one.allowed).toBe(true);
    expect([two.allowed, two.reason]).toEqual([false, 'credential already used']);
    // Once the store has let go of the key, the check after it refuses.
    vi.setSystemTime(at(0));
    await secondUseRefused(g, signed(agent), mark, {}, FORGOTTEN);
  });

  test('when a grant epoch or the status list is slow', async () => {
    const { root, agent, credential, list } = company({ delegateeEpoch: 3 });
    const epoch = slow(() => 3);
    const trust = { roots: [root.did], acceptDelegates: true };
    const g = guard(trust, { epochs: { epoch: async () => epoch() } });
    await secondUseRefused(g, credential, epoch);
    void agent;

    vi.setSystemTime(at(0));
    const fetch = slow(() => list);
    const listed = guard(trust, { statusFetch: async (url) => fetch(url) }, { checks: { revocation: true } });
    await secondUseRefused(listed, credential, fetch);
  });

  test('a first use and a presentation that end during the check are refused', async () => {
    const agent = newKey('did:web:agent.example');
    const fetch = slow(() => document(agent));
    const g = guard({ issuers: [agent.did] }, { didFetch: async (url) => fetch(url) });
    fetch.to = AFTER;
    for (const consume of [true, false]) {
      vi.setSystemTime(at(BEFORE));
      const d = await g.check(signed(agent), { ...CALL, consume });
      expect([d.allowed, d.note]).toEqual([false, LATE]);
    }
  });

  test('a look-up that ends in time changes nothing', async () => {
    const agent = newKey('did:web:agent.example');
    const fetch = slow(() => document(agent));
    const g = guard({ issuers: [agent.did] }, { didFetch: async (url) => fetch(url) });
    fetch.to = LIFE + SKEW; // the last moment it counts
    const credential = signed(agent);
    vi.setSystemTime(at(BEFORE));
    expect((await g.check(credential, CALL)).allowed).toBe(true);
    vi.setSystemTime(at(BEFORE));
    expect((await g.check(credential, CALL)).reason).toBe('credential already used');
  });

  test('a proof that expires during the check is refused', async () => {
    const agent = newKey();
    const { proof: _, ...body } = signed(agent);
    void _;
    const unsigned: Obj = {
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      created: iso(at(0)),
      expires: iso(at(60)),
      verificationMethod: agent.method,
      proofPurpose: 'assertionMethod',
    };
    const signature = crypto.sign(null, hashData(body, unsigned as never), agent.priv);
    const credential = { ...body, proof: attachSignature(unsigned as never, signature) };
    const source = slow(() => ({}));
    const g = guard({ issuers: [agent.did] }, { authoritySource: async () => source() as never });
    for (const consume of [false, true]) {
      vi.setSystemTime(at(60 + SKEW - 1));
      source.to = 60 + SKEW + 1;
      const d = await g.check(credential, { ...CALL, consume });
      expect([d.allowed, d.note]).toEqual([false, LATE]);
    }
    vi.setSystemTime(at(10));
    source.to = undefined;
    expect((await g.check(credential, CALL)).allowed).toBe(true);
  });

  test('a session that ends during the check is refused', async () => {
    const { root, agent, credential } = company({ delegateeEpoch: 3 });
    const vitals = newKey();
    const livePass: Obj = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential', 'LivePass'],
      issuer: vitals.did,
      validFrom: iso(at(0)),
      validUntil: iso(at(60)),
      credentialSubject: { id: agent.did, initialTrust: 1, decayLambda: 0 },
    };
    livePass.proof = buildProof(livePass, { privateKey: vitals.priv, verificationMethod: vitals.method, created: at(0) });
    const epoch = slow(() => 3);
    const g = guard(
      { roots: [root.did], acceptDelegates: true },
      { epochs: { epoch: async () => epoch() } },
      {
        heartbeat: { vitals: [vitals.did] },
        freshness: { tiers: { sensitive: { requireSession: true } } },
      },
    );
    const call = { ...CALL, tier: 'sensitive', livePass: livePass };
    vi.setSystemTime(at(60 + SKEW - 1));
    epoch.to = 60 + SKEW + 1;
    const d = await g.check(credential, call);
    expect([d.allowed, d.reason]).toEqual([false, 'no live session']);
    epoch.to = undefined;
    vi.setSystemTime(at(10));
    expect((await g.check(credential, call)).allowed).toBe(true);
  });

  test('a session that ends while the store answers is refused', async () => {
    const agent = newKey();
    const vitals = newKey();
    const livePass: Obj = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential', 'LivePass'],
      issuer: vitals.did,
      validFrom: iso(at(0)),
      validUntil: iso(at(60)),
      credentialSubject: { id: agent.did, initialTrust: 1, decayLambda: 0 },
    };
    livePass.proof = buildProof(livePass, { privateKey: vitals.priv, verificationMethod: vitals.method, created: at(0) });
    const inner = new MemoryReplayStore();
    const mark = slow((key: string, until: number) => inner.checkAndMark(key, until, Date.now()));
    const store: ReplayStore = { checkAndMark: async (key, until) => mark(key, until) };
    const g = guard(
      { issuers: [agent.did] },
      { replayStore: store },
      {
        heartbeat: { vitals: [vitals.did] },
        freshness: { tiers: { sensitive: { requireSession: true } } },
      },
    );
    const call = { ...CALL, tier: 'sensitive', livePass: livePass };
    vi.setSystemTime(at(60 + LIVE_PASS_SKEW - 1));
    mark.to = 60 + LIVE_PASS_SKEW + 1;
    const d = await g.check(signed(agent), call);
    expect(mark.asked).toBe(1);
    expect([d.allowed, d.reason]).toEqual([false, 'no live session']);
    mark.to = undefined;
    vi.setSystemTime(at(60 + LIVE_PASS_SKEW - 1));
    expect((await g.check(signed(agent), call)).allowed).toBe(true);
  });
});

describe('the guard, more', () => {
  for (const slowOne of ['the key look-up', 'the store'] as const) {
    test(`a workspace binding that ends during ${slowOne} is refused`, async () => {
      const agent = slowOne === 'the key look-up' ? newKey('did:web:agent.example') : newKey();
      const peer = 'spiffe://example.org/agent/a';
      // The binding counts up to 100 s and 30 s of skew; the credential for 300 s.
      const binding = issueBinding({ did: agent.did, verificationMethod: agent.method, privateKey: agent.priv }, peer, {
        validSeconds: 100,
        now: at(0),
      });
      let ready = false;
      const key = slow(() => (ready ? crypto.createPublicKey(agent.priv) : null));
      const inner = new MemoryReplayStore();
      const mark = slow((k: string, until: number) => inner.checkAndMark(k, until, Date.now()));
      const store: ReplayStore = { checkAndMark: async (k, until) => mark(k, until) };
      const moving = slowOne === 'the key look-up' ? key : mark;
      const check = async () => {
        // New bindings each time, whose key is not found until the call, so
        // the key is looked up at each call.
        ready = false;
        const spiffe = new SpiffeBindings([binding], slowOne === 'the key look-up' ? { keyResolver: key } : {});
        ready = true;
        const g = guard(
          { issuers: [agent.did] },
          { replayStore: store, spiffe, didFetch: async () => document(agent) },
        );
        vi.setSystemTime(at(129));
        return g.check(signed(agent), { ...CALL, peerSpiffeId: peer } as never);
      };
      expect((await check()).allowed).toBe(true);
      const asked = moving.asked;
      moving.to = 135;
      const d = await check();
      expect(moving.asked).toBeGreaterThan(asked);
      expect([d.allowed, d.reason, d.detail]).toEqual([false, 'untrusted issuer', 'the SPIFFE binding did not verify']);
      moving.to = undefined;
      expect((await check()).allowed).toBe(true);
    });
  }

  test('a refusal keeps its own note when the credential ends after it', async () => {
    // The log says the credential ended during the check only when that is
    // why it was refused. The clock passes the end just after the verifier
    // decided (its first reading after the DID document came), on a
    // credential whose signature is wrong.
    const agent = newKey('did:web:agent.example');
    const bad = signed(agent);
    const proof = bad.proof as Obj;
    const value = proof.proofValue as string;
    bad.proof = { ...proof, proofValue: value.slice(0, -3) + (value.endsWith('abc') ? 'abd' : 'abc') };
    let moveNext = false;
    const now = (): Date => {
      const reading = new Date();
      if (moveNext) {
        moveNext = false;
        vi.setSystemTime(at(AFTER));
      }
      return reading;
    };
    const didFetch = async () => {
      moveNext = true;
      return document(agent);
    };
    const g = guard({ issuers: [agent.did] }, { didFetch, now });
    vi.setSystemTime(at(BEFORE));
    const d = await g.check(bad, CALL);
    expect([d.allowed, d.reason]).toEqual([false, 'credential did not verify']);
    expect(Date.now()).toBe(at(AFTER).getTime());
    expect(d.note).not.toBe(LATE);
    // Ended during the check, and refused for it: the note says so.
    const fetch = slow(() => document(agent));
    const g2 = guard({ issuers: [agent.did] }, { didFetch: async (url) => fetch(url) });
    vi.setSystemTime(at(BEFORE));
    fetch.to = AFTER;
    const late = await g2.check(signed(agent), CALL);
    expect([late.allowed, late.note]).toEqual([false, LATE]);
  });
});

/** A store on the computer's clock that drops a key the moment it has ended. */
function forgetful(): ReplayStore {
  const held = new Map<string, number>();
  return {
    checkAndMark(key, until) {
      for (const [k, end] of held) if (end <= Date.now()) held.delete(k);
      if (held.has(key)) return false;
      held.set(key, until);
      return true;
    },
  };
}

describe('verify and the chains', () => {
  test('when the DID document is slow', async () => {
    const agent = newKey('did:web:agent.example');
    const credential = signed(agent);
    const store = forgetful();
    const own = new Verifier({ replayStore: store });
    for (const run of [
      (options: Obj) => verify(credential, undefined, { replayStore: store, ...options }),
      (options: Obj) => Verifier.verify(JSON.stringify(credential), undefined, SKEW, { replayStore: forgetful(), ...options }),
      (options: Obj) => own.checkVouchCredential({ ...credential }, options),
    ]) {
      vi.setSystemTime(at(0));
      const fetch = slow(() => document(agent));
      const check = () => run({ fetchDidDocument: async (url: string) => fetch(url) });
      const first = await check();
      // The three share a store where they can, so only the first of them is new.
      if (!first.valid) expect(first.reason).toBe('this credential was already used');
      vi.setSystemTime(at(BEFORE));
      fetch.to = AFTER;
      const during = await check();
      expect([during.valid, during.reason]).toEqual([false, EXPIRED]);
    }
  });

  test('when the did:webvh log is slow', async () => {
    const log = basic('example.com:dids:issuer');
    const issuer = { ...newKey(log.did), priv: privateKey(ASSERTION_SEED) };
    const fetch = slow(() => log.bytes());
    const options = { fetchDidLog: async () => fetch(), replayStore: forgetful() };
    const credential = signed(issuer);
    const [first, during] = await twice(() => verify(credential, undefined, options), fetch);
    expect([first.valid, during.valid, during.reason]).toEqual([true, false, EXPIRED]);
  });

  test('when a resolver, the status list or the store is slow', async () => {
    const agent = newKey('did:web:agent.example');
    const store = forgetful();
    const resolver = slow(() => agent.multikey);
    const credential = signed(agent);
    const options = { keyResolver: () => resolver(), allowDidResolution: false, replayStore: store };
    const [first, during] = await twice(() => verify(credential, undefined, options), resolver);
    expect([first.valid, during.valid, during.reason]).toEqual([true, false, EXPIRED]);

    vi.setSystemTime(at(0));
    const { root, credential: chained, list } = company();
    const fetch = slow(() => list);
    const lists = { trustedRoot: [root.did], fetchStatusList: async () => fetch(), replayStore: store };
    const [one, two] = await twice(() => verify(chained, undefined, lists), fetch);
    expect([one.valid, two.valid, two.reason]).toEqual([true, false, EXPIRED]);

    vi.setSystemTime(at(0));
    const plain = newKey();
    const mark = slow((key: string, until: number) => store.checkAndMark(key, until) as boolean);
    const slowly = { replayStore: { checkAndMark: async (key: string, until: number) => mark(key, until) } };
    const again = signed(plain);
    // The store still holds the key just past the end: a second use is a replay.
    const [a, b] = await twice(() => verify(again, plain.multikey, slowly), mark);
    expect([a.valid, b.valid, b.reason]).toEqual([true, false, 'this credential was already used']);
    // Once the store has let go of the key, the check after it refuses.
    vi.setSystemTime(at(0));
    const later = signed(plain);
    const [c, e] = await twice(() => verify(later, plain.multikey, slowly), mark, FORGOTTEN);
    expect([c.valid, e.valid, e.reason]).toEqual([true, false, EXPIRED]);
  });

  test('with no replay store, a credential that ended is refused', async () => {
    const agent = newKey('did:web:agent.example');
    const resolver = slow(() => agent.multikey);
    vi.setSystemTime(at(BEFORE));
    resolver.to = AFTER;
    const options = { keyResolver: () => resolver(), allowDidResolution: false, replayStore: false as const };
    const outcome = await verify(signed(agent), undefined, options);
    expect([outcome.valid, outcome.reason]).toEqual([false, EXPIRED]);
  });

  test('another call that let go of ended keys meanwhile makes no difference', async () => {
    const agent = newKey('did:web:agent.example');
    const store = new MemoryReplayStore({ maxEntries: 1 });
    const credential = signed(agent);
    let late = false;
    const keyResolver = () => {
      if (late) {
        vi.setSystemTime(at(AFTER));
        // Full of an ended key: it makes room for this one.
        store.checkAndMark('0'.repeat(64), at(AFTER).getTime() + 1, Date.now());
        vi.setSystemTime(at(AFTER + 1));
      }
      return agent.multikey;
    };
    const check = () => verify(credential, undefined, { keyResolver, allowDidResolution: false, replayStore: store });
    expect((await check()).valid).toBe(true);
    vi.setSystemTime(at(BEFORE));
    late = true;
    expect((await check()).valid).toBe(false);
  });

  test('a time the caller fixed stays fixed', async () => {
    // Every date is judged at `now`, however long the check takes. Only the
    // answer of a replay store, which forgets in real time, counts the seconds
    // the check took.
    const agent = newKey('did:web:agent.example');
    const credential = signed(agent);
    let passed = 0;
    let takes = 0;
    vi.spyOn(performance, 'now').mockImplementation(() => passed);
    const keyResolver = () => {
      passed += takes;
      return agent.multikey;
    };
    const check = (seconds: number, replayStore: ReplayStore | false) =>
      verify(credential, undefined, { keyResolver, allowDidResolution: false, replayStore, now: at(seconds) });
    for (takes of [0, 5000, 40_000]) expect((await check(LIFE + SKEW, false)).valid).toBe(true);
    takes = 5000;
    expect((await check(LIFE, new MemoryReplayStore())).valid).toBe(true);
    const outcome = await check(BEFORE, new MemoryReplayStore());
    expect([outcome.valid, outcome.reason]).toEqual([false, EXPIRED]);
    // Part of a second counts too.
    takes = 250;
    expect((await check(LIFE + SKEW - 5, new MemoryReplayStore())).valid).toBe(true);
    const late = await check(LIFE + SKEW - 0.1, new MemoryReplayStore());
    expect([late.valid, late.reason]).toEqual([false, EXPIRED]);
  });

  test('a shared store with a fixed time is asked at that time', async () => {
    const agent = newKey('did:web:agent.example');
    let passed = 0;
    vi.spyOn(performance, 'now').mockImplementation(() => passed);
    const asked: number[] = [];
    const inner = new MemoryReplayStore();
    const store: ReplayStore = {
      checkAndMark: (key: string, until: number, nowMs?: number) => {
        asked.push(nowMs as number);
        return inner.checkAndMark(key, until, nowMs);
      },
    } as ReplayStore;
    const keyResolver = () => {
      passed += 40_000;
      return agent.multikey;
    };
    const result = await verify(signed(agent), undefined, { keyResolver, allowDidResolution: false, replayStore: store, now: at(0) });
    expect(result.valid).toBe(true);
    expect(asked).toEqual([at(0).getTime()]);
  });

  test('the guard judges every date on its own clock', async () => {
    const agent = newKey('did:web:agent.example');
    let passed = 0;
    vi.spyOn(performance, 'now').mockImplementation(() => passed);
    const fetch = async () => {
      passed += 40_000;
      return document(agent);
    };
    const g = guard({ issuers: [agent.did] }, { didFetch: fetch, now: () => at(BEFORE) });
    expect((await g.check(signed(agent), CALL)).allowed).toBe(true);
  });

  test('remember once counts a proof that ends first', async () => {
    const agent = newKey();
    const { proof: _, ...body } = signed(agent);
    void _;
    const unsigned: Obj = {
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      created: iso(at(0)),
      expires: iso(at(60)),
      verificationMethod: agent.method,
      proofPurpose: 'assertionMethod',
    };
    const signature = crypto.sign(null, hashData(body, unsigned as never), agent.priv);
    const credential = { ...body, proof: attachSignature(unsigned as never, signature) };
    vi.setSystemTime(at(60 + SKEW));
    expect(await rememberOnce(forgetful(), credential, agent.did, SKEW)).toBeNull();
    vi.setSystemTime(at(60 + SKEW + 1));
    expect(await rememberOnce(forgetful(), credential, agent.did, SKEW)).toBe(EXPIRED);
    expect(await rememberOnce(false, credential, agent.did, SKEW)).toBe(EXPIRED);
  });

  test('a device chain whose last step ends during the check', async () => {
    const root = await AgentIdentity.create(undefined, { persist: false });
    const device = await AgentIdentity.create(undefined, { persist: false });
    const grant = await enrollDevice(root, { deviceDid: device.did, ...INTENT });
    const action = await device.sign({ ...INTENT, parentCredential: grant, validSeconds: LIFE } as never);
    const asked = slow(() => false);
    const check = (replayStore: ReplayStore | false) =>
      verifyDelegatedChain([grant, action], {
        trustedRoot: { [root.did]: root.publicKeyJwk },
        // The last question asked, once every signature was checked.
        revoked: (who: string) => who === (action as unknown as Obj).id && asked(),
        replayStore,
      } as never);
    const store = forgetful();
    const [first, during] = await twice(() => check(store), asked);
    expect([first.ok, during.ok, during.reason]).toEqual([true, false, EXPIRED]);
    // With nothing remembered, the end still counts.
    vi.setSystemTime(at(BEFORE));
    asked.to = AFTER;
    expect((await check(false)).ok).toBe(false);
  });

  test('a separate grant whose proof ends during the check is refused', async () => {
    // A grant sent beside the action, not inside it, counts only while its
    // proof does, up to the mark and after the store answers.
    const [root, device] = [newKey(), newKey()];
    // The grant counts for an hour, its proof up to 60 s and 30 s of skew.
    const { proof: _, ...body } = signed(root, 3600, { ...INTENT, delegatee: device.did });
    void _;
    const unsigned: Obj = {
      type: 'DataIntegrityProof',
      cryptosuite: 'eddsa-jcs-2022',
      created: iso(at(0)),
      expires: iso(at(60)),
      verificationMethod: root.method,
      proofPurpose: 'assertionMethod',
    };
    const grant = { ...body, proof: attachSignature(unsigned as never, crypto.sign(null, hashData(body, unsigned as never), root.priv)) };
    const asked = slow(() => false);
    const inner = new MemoryReplayStore();
    const mark = slow((key: string, until: number) => inner.checkAndMark(key, until, Date.now()));
    const store: ReplayStore = { checkAndMark: async (key, until) => mark(key, until) };
    const check = (replayStore: ReplayStore | false, options: Obj = {}) => {
      const now = new Date();
      const { proof: __, ...action } = signed(device, 40);
      void __;
      const timed = { ...action, validFrom: iso(now), validUntil: iso(new Date(now.getTime() + 40_000)) };
      const actionCred = { ...timed, proof: buildProof(timed, { privateKey: device.priv, verificationMethod: device.method, created: now }) };
      return verifyDelegatedChain([grant, actionCred], {
        trustedRoot: { [root.did]: root.multikey },
        revoked: (who: string) => who === device.did && asked(),
        checkStatus: false,
        replayStore,
        ...options,
      } as never);
    };
    vi.setSystemTime(at(88));
    expect((await check(store)).ok).toBe(true);
    for (const [moving, kept] of [
      [asked, false],
      [asked, store],
      [mark, store],
    ] as const) {
      vi.setSystemTime(at(88));
      moving.to = 95;
      const result = await check(kept);
      moving.to = undefined;
      expect([result.ok, result.reason]).toEqual([false, EXPIRED]);
    }
    vi.setSystemTime(at(95));
    expect((await check(false)).ok).toBe(false);
  });

  test('a fixed time on the exact end with a store is refused', async () => {
    // A known limit, kept on purpose: with a store, the time the check took
    // counts after the store answers, so a fixed time right on the end is
    // already past it. Without a store the same time is still in the window.
    const agent = newKey();
    const credential = signed(agent);
    const check = (seconds: number, replayStore: ReplayStore | false) =>
      verify(credential, agent.multikey, { replayStore, now: at(seconds) });
    expect((await check(LIFE + SKEW, false)).valid).toBe(true);
    const stored = await check(LIFE + SKEW, new MemoryReplayStore());
    expect([stored.valid, stored.reason]).toEqual([false, EXPIRED]);
    expect((await check(LIFE + SKEW - 1, new MemoryReplayStore())).valid).toBe(true);
  });

  test('a credential that has ended is not remembered as a first use', async () => {
    const agent = newKey();
    const credential = signed(agent);
    const store = forgetful();
    const remember = (kept: ReplayStore | false = store, skew = SKEW) => rememberOnce(kept, credential, agent.did, skew);
    expect(await remember()).toBeNull();
    expect(await remember()).toBe('this credential was already used');
    vi.setSystemTime(at(LIFE + SKEW));
    expect(await remember()).toBe('this credential was already used');
    vi.setSystemTime(at(AFTER));
    expect(await remember()).toBe(EXPIRED);
    expect(await remember(false)).toBe(EXPIRED);
    // A longer clock skew, given by the caller, still counts.
    expect(await remember(false, 60)).toBeNull();
  });
});

const LIST_ENDED = 'a status list stopped counting while the call was being checked';

/** A shared store on the computer's clock, slow when told to be. */
function slowStore() {
  const inner = new MemoryReplayStore();
  const mark = slow((key: string, until: number) => inner.checkAndMark(key, until, Date.now()));
  const store: ReplayStore = { checkAndMark: async (key, until) => mark(key, until) };
  return { store, mark };
}

describe('a status list or an authority state that stops counting during the check', () => {
  for (const slowOne of ['the authority source', 'the store'] as const) {
    const listGuard = (list: Obj, root: Key, extra: Obj = {}) => {
      const { store, mark } = slowStore();
      const source = slow(() => ({ lastSeenEpoch: 1 }));
      const g = guard(
        { roots: [root.did], acceptDelegates: true },
        {
          statusFetch: async () => list,
          replayStore: store,
          ...(slowOne === 'the authority source' && { authoritySource: async () => source() as never }),
        },
        { checks: { revocation: true }, ...extra },
      );
      return { g, moving: slowOne === 'the store' ? mark : source };
    };

    test(`a grant status list that ends during ${slowOne} is refused`, async () => {
      // The list counts until 100 seconds plus the skew.
      const { root, again, list } = company({}, 100);
      const { g, moving } = listGuard(list, root);
      vi.setSystemTime(at(100 + SKEW - 1));
      expect((await g.check(again(), CALL)).allowed).toBe(true);
      moving.to = 100 + SKEW + 5;
      vi.setSystemTime(at(100 + SKEW - 1));
      const during = await g.check(again(), CALL);
      expect([during.allowed, during.reason, during.note]).toEqual([false, 'grant status unavailable', LIST_ENDED]);
      // The same call checked at that time is refused for the same reason.
      moving.to = undefined;
      vi.setSystemTime(at(100 + SKEW + 5));
      const direct = await g.check(again(), CALL);
      expect([direct.allowed, direct.reason]).toEqual([false, 'grant status unavailable']);
    });

    test(`a status list that gets too old during ${slowOne} is refused`, async () => {
      const { root, again, list } = company();
      const { g, moving } = listGuard(list, root, { freshness: { tiers: { routine: { statusMaxAge: '100s' } } } });
      vi.setSystemTime(at(99));
      expect((await g.check(again(), CALL)).allowed).toBe(true);
      moving.to = 101;
      vi.setSystemTime(at(99));
      const during = await g.check(again(), CALL);
      expect([during.allowed, during.reason, during.note]).toEqual([false, 'grant status unavailable', LIST_ENDED]);
      moving.to = undefined;
      vi.setSystemTime(at(101));
      const direct = await g.check(again(), CALL);
      expect([direct.allowed, direct.reason, direct.note]).toEqual([
        false,
        'grant status unavailable',
        'the status list is older than this tier accepts',
      ]);
    });
  }

  test("the credential's own status list that ends while the store answers is refused", async () => {
    const agent = newKey();
    const url = 'https://agent.example/status';
    const list = buildStatusListCredential({
      issuerDid: agent.did,
      statusList: new StatusList({ statusListId: url, statusPurpose: 'revocation' }),
      validFrom: at(0),
      validSeconds: 100,
    }) as unknown as Obj;
    const signedList = { ...list, proof: buildProof(list, { privateKey: agent.priv, verificationMethod: agent.method, created: at(0) }) };
    const own = (): Obj => {
      const body = { ...signed(agent), credentialStatus: buildStatusListEntry({ statusListCredential: url, statusListIndex: 3 }) };
      const { proof: _, ...rest } = body;
      void _;
      return { ...rest, proof: buildProof(rest, { privateKey: agent.priv, verificationMethod: agent.method, created: at(0) }) };
    };
    const { store, mark } = slowStore();
    const g = guard(
      { issuers: [agent.did] },
      { statusFetch: async () => signedList, replayStore: store },
      { checks: { revocation: true } },
    );
    vi.setSystemTime(at(100 + SKEW - 1));
    expect((await g.check(own(), CALL)).allowed).toBe(true);
    mark.to = 100 + SKEW + 5;
    vi.setSystemTime(at(100 + SKEW - 1));
    const during = await g.check(own(), CALL);
    expect([during.allowed, during.reason, during.note]).toEqual([false, 'revocation status unavailable', LIST_ENDED]);
  });

  test('verify refuses a status list that ends while the store answers', async () => {
    const { root, again, list } = company({}, 100);
    const { store, mark } = slowStore();
    const check = () =>
      verify(again(), undefined, { trustedRoot: [root.did], replayStore: store, fetchStatusList: async () => list });
    vi.setSystemTime(at(100 + SKEW - 1));
    expect((await check()).valid).toBe(true);
    mark.to = 100 + SKEW + 5;
    vi.setSystemTime(at(100 + SKEW - 1));
    const during = await check();
    expect([during.valid, during.reason]).toEqual([false, 'delegation_status_unavailable']);
    mark.to = undefined;
    vi.setSystemTime(at(100 + SKEW + 5));
    const direct = await check();
    expect([direct.valid, direct.reason]).toEqual([false, 'delegation_status_unavailable']);
  });

  test('the status list end rule reads every time on the list', () => {
    const t = (seconds: number) => iso(at(seconds));
    const ns = (seconds: number) => BigInt(at(seconds).getTime()) * 1_000_000n;
    const ends = statusEnds(
      {
        a: { validUntil: t(100), proof: { expires: t(50) } },
        b: { validUntil: t(200), proof: [{ expires: t(300) }, {}] },
        c: { proof: {} },
        d: { validUntil: 'not a time' },
        e: { validUntil: t(200), proof: [{ expires: 7 }] },
      },
      SKEW,
    );
    expect(ends).toEqual(
      new Map([
        ['a', ns(50 + SKEW)],
        ['b', ns(200 + SKEW)],
        ['d', 0n],
        ['e', 0n],
      ]),
    );
    const own = { credentialStatus: [{ statusListCredential: 'a' }, 'junk'] };
    const two = new Map([
      ['a', ns(80)],
      ['b', ns(60)],
    ]);
    expect(statusRefusal(own, two, ns(60))).toBeNull();
    expect(statusRefusal(own, two, ns(61))).toBe('delegation_status_unavailable');
    expect(statusRefusal(own, two, ns(81))).toBe('status_unavailable');
    expect(statusRefusal({}, new Map([['a', ns(0)]]), ns(0))).toBeNull();
  });

  test('an authority state that ends while the store answers is refused', async () => {
    const agent = newKey();
    const vitals = newKey();
    const authority = newKey();
    const state = signAuthorityState(
      {
        issuerDid: authority.did,
        credentialId: `urn:uuid:${crypto.randomUUID()}`,
        authorityEpoch: 3,
        status: 'active',
        validFrom: iso(at(0)),
        validUntil: iso(at(100)),
        subjectDid: agent.did,
      },
      { privateKey: authority.priv, verificationMethod: authority.method },
    );
    // The live pass outlives the state it records, so only the state's own end
    // can refuse the call.
    const livePass: Obj = {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential', 'LivePass'],
      issuer: vitals.did,
      validFrom: iso(at(0)),
      validUntil: iso(at(600)),
      credentialSubject: {
        id: agent.did,
        initialTrust: 1,
        decayLambda: 0,
        authorityStateDigest: authorityStateDigest(state),
        authorityEpoch: 3,
        authorityStatus: 'active',
        authorityIssuer: authority.did,
      },
    };
    livePass.proof = buildProof(livePass, { privateKey: vitals.priv, verificationMethod: vitals.method, created: at(0) });
    const { store, mark } = slowStore();
    const facts = { state, trustedAuthorities: [authority.did], requirePostQuantum: false, lastSeenEpoch: 3 };
    const g = guard(
      { issuers: [agent.did] },
      { replayStore: store, authoritySource: () => facts as never },
      { heartbeat: { vitals: [vitals.did] } },
    );
    const call = { ...CALL, livePass: livePass };
    vi.setSystemTime(at(100 + SKEW - 1));
    expect((await g.check(signed(agent), call)).allowed).toBe(true);
    mark.to = 100 + SKEW + 5;
    vi.setSystemTime(at(100 + SKEW - 1));
    const during = await g.check(signed(agent), call);
    expect([during.allowed, during.reason]).toEqual([false, 'authority not fresh']);
    mark.to = undefined;
    vi.setSystemTime(at(100 + SKEW + 5));
    const direct = await g.check(signed(agent), call);
    expect([direct.allowed, direct.reason, direct.note]).toEqual([false, 'authority not fresh', during.note]);
  });
});
