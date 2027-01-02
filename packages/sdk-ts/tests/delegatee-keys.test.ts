/**
 * Grants that name the post-quantum keys of the agent they are for, and
 * callers a server names itself.
 *
 * Replays test-vectors/delegatee-keys/vector.json, which the Python reference
 * wrote, through the core, the verifier, the fleet verifier and a whole guard,
 * and then the parts that are TypeScript's own.
 */
import * as fs from 'fs';
import * as path from 'path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  AgentIdentity,
  Guard,
  HasuraWebhook,
  MemoryJobStore,
  MemoryReplayStore,
  Signer,
  agentLine,
  didWebToUrl,
  didWebvhToUrl,
  generateMLDSAKeyPair,
  grantChain,
  policyFromObject,
  readAgentLine,
  verify,
  verifyDelegatedChain,
  type Call,
  type Decision,
  type GuardOptions,
} from '../src/index';

// A did:webvh log is fetched by the SDK itself: hand the entry's log over.
const logs = vi.hoisted(() => ({ served: {} as Record<string, string | null> }));
vi.mock('../src/safe-fetch', async (original) => ({
  ...((await original()) as object),
  safeFetchBytes: async (url: string) => {
    const text = logs.served[url];
    if (typeof text !== 'string') throw new Error(`there is no log at ${url}`);
    return new TextEncoder().encode(text);
  },
}));
import { ruleCall } from '../src/core';
import { noteNamedKeys } from '../src/grant-chain';
import { jobVitalsKeys } from '../src/job';
import { encodeMLDSAPublic } from '../src/multikey';
import { callersByName } from '../src/policy/names';
import { verifyOnClock } from '../src/verifier';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

useRealPostQuantumDefaults();

 
type Entry = Record<string, any>;
const VECTOR = JSON.parse(
  fs.readFileSync(path.join(__dirname, '../../../test-vectors/delegatee-keys/vector.json'), 'utf8'),
) as Record<string, Entry[]>;

const own = (keys: Record<string, string> | undefined) => (did: string) =>
  keys !== undefined && Object.prototype.hasOwnProperty.call(keys, did) ? keys[did] : null;

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('the shared vector', () => {
  // With no names sent the core decides alone: the verifier always sends them.
  it.each(VECTOR.cases.filter((c) => 'callersByName' in c.request).map((c) => [c.name, c]))('%s', async (_name, c) => {
    const { request, expect: said } = c as Entry;
    const answer = await verifyOnClock(
      request.credential,
      undefined,
      30,
      {
        trustedRoot: request.trustedRoot,
        mldsaKeyResolver: own(request.mldsaKeys),
        slhdsa128KeyResolver: own(request.slhdsa128Keys),
        keyResolver: own(request.resolvedKeys),
        requirePostQuantum: request.requirePostQuantum ?? true,
        now: new Date(request.now),
        checkStatus: false,
        replayStore: false,
      },
      request.callersByName,
    );
    expect(answer.valid).toBe(said.valid === true);
    if (said.valid) expect(answer.passport?.keyNamedBy ?? null).toBe(said.keyNamedBy);
    else if (said.reason !== undefined) expect(answer.reason).toBe(said.reason);
    else expect(answer.reason).toMatch(/^missing ML-DSA key/);
  });

  it.each(VECTOR.lines.map((l) => [l.name, l]))('line: %s', (_name, l) => {
    const { text, read } = l as Entry;
    if (read === null) {
      expect(() => readAgentLine(text)).toThrow();
      return;
    }
    expect(readAgentLine(text)).toEqual(read);
    expect(agentLine(read.did, read.delegateeKeys ?? {})).toBe(text.trim());
  });

  it.each(VECTOR.names.map((n) => [n.name, n]))('names: %s', (_name, n) => {
    expect(callersByName((n as Entry).document, (n as Entry).also)).toEqual((n as Entry).dids);
  });

  it.each(VECTOR.walks.map((w) => [w.name, w]))('walk: %s', (_name, w) => {
    const { request, expect: said } = w as Entry;
    expect(noteNamedKeys(request.named, request.grant, request)).toEqual(said.ok.problem ?? said.ok.named);
  });

  it.each(VECTOR.vitalsKeys.map((v) => [v.name, v]))('vitals keys: %s', (_name, v) => {
    const { request, expect: said } = v as Entry;
    const { card, ownerMldsaPublicKey, given } = request;
    const ask = () => jobVitalsKeys(card, { ownerMldsaPublicKey, given });
    if (said.error) expect(ask).toThrow();
    else expect(ask()).toEqual(said);
  });

  it.each(VECTOR.tiers.map((t) => [t.name, t]))('tier: %s', (_name, t) => {
    expect(ruleCall<{ tier: string }>('policyRules', (t as Entry).request).tier).toBe((t as Entry).tier);
  });

  it.each(VECTOR.fleets.map((f) => [f.name, f]))('fleet: %s', async (_name, f) => {
    const entry = f as Entry;
    vi.useFakeTimers({ now: new Date(VECTOR.cases[0].request.now), toFake: ['Date'] });
    const result = await verifyDelegatedChain(entry.credentials, {
      trustedRoot: entry.trustedRoot,
      mldsaKeys: entry.mldsaKeys,
      requirePostQuantum: entry.requirePostQuantum,
      allowDidResolution: false,
      replayStore: false,
    });
    expect(result.ok).toBe(entry.expect.ok);
    expect(result.reason ?? null).toBe(entry.expect.reason);
    if (result.ok) expect(result.leaf?.keyNamedBy ?? null).toBe(entry.expect.keyNamedBy);
  });

  // Most are under a job card, where the core answers without the names: a
  // guard that forgets to send them allows a call that must be refused.
  it.each(VECTOR.guards.map((g) => [g.name, g]))('guard: %s', async (_name, g) => {
    const entry = g as Entry;
    logs.served = Object.fromEntries(
      Object.entries((entry.logs ?? {}) as Record<string, string | null>).map(([did, text]) => [didWebvhToUrl(did), text])
    );
    const guard = new Guard(policyFromObject(entry.policy), {
      jobStore: new MemoryJobStore(entry.storeId),
      now: () => new Date(entry.now),
      audit: false,
      log: false,
      ...(entry.documents && {
        didFetch: async (url: string) =>
          structuredClone(Object.entries(entry.documents).find(([did]) => didWebToUrl(did) === url)![1]) as never,
      }),
      ...(entry.bodies && {
        didFetch: async (url: string) =>
          JSON.parse(Object.entries(entry.bodies as Record<string, string>).find(([did]) => didWebToUrl(did) === url)![1]),
      }),
    });
    const { action, arguments: args, credential, callersByName: names } = entry;
    const decision = await guard.checkCall({ action, arguments: args, credential }, { callersByName: names });
    expect(decision.allowed).toBe(entry.expect.allowed);
    if (decision.allowed) expect((decision.passport as Entry).keyNamedBy ?? null).toBe(entry.expect.keyNamedBy);
    else expect(decision.reason).toBe(entry.expect.reason);
    if (String(entry.name).includes('deactivated')) expect(decision.note).toContain('did_deactivated');
  });

  // An answer that came and is no document is refused, whatever is pinned.
  it.each([
    ['a timeout', new Error('too slow'), true],
    ['no JSON', new SyntaxError('not JSON'), false],
  ])('both pins when the fetch of the document gives: %s', async (_name, error, allowed) => {
    const name = 'a-did-document-of-another-did-and-both-pins';
    const entry = (VECTOR.guards as Entry[]).find((g) => g.name === name)!;
    const guard = new Guard(policyFromObject(entry.policy), {
      jobStore: new MemoryJobStore(entry.storeId),
      now: () => new Date(entry.now),
      audit: false,
      log: false,
      replayStore: new MemoryReplayStore(),
      didFetch: async () => {
        throw error;
      },
    });
    const { action, arguments: args, credential } = entry;
    expect((await guard.checkCall({ action, arguments: args, credential })).allowed).toBe(allowed);
  });

  it.each(VECTOR.webhooks.map((w) => [w.name, w]))('webhook: %s', async (_name, w) => {
    const entry = w as Entry;
    const guard = new Guard(policyFromObject(entry.policy), { now: () => new Date(entry.now), audit: false, log: false });
    const hook = new HasuraWebhook(guard, { resource: entry.resource, roles: entry.roles });
    const [ok, session] = await hook.authenticate(Object.fromEntries(entry.headers));
    expect(ok).toBe(entry.expect.allowed);
    expect(ok ? session['X-Hasura-Role'] : null).toBe(entry.expect.role);
  });
});

const READ = { action: 'read', target: 'acme', resource: 'docs' };
const CALL: Call = { action: 'read', resource: 'docs/q3' };

const agent = () => AgentIdentity.create(undefined, { persist: false, allowKeyExport: true });

/** `who`'s name and Ed25519 key with another ML-DSA key, and the line that lends it that key. */
async function forged(who: AgentIdentity): Promise<{ signer: Signer; line: string }> {
  const mldsaKey = generateMLDSAKeyPair(44);
  const signer = new Signer({ privateKey: who.privateKeyJwk(), did: who.did, mldsaKey } as never);
  return { signer, line: `${who.did}=${encodeMLDSAPublic(mldsaKey.publicKey)}` };
}

const pin = async (who: AgentIdentity, both = true) => ({
  ed25519: await who.signer.getPublicKeyMultikey(),
  ...(both && { mldsa: who.signer.publicKeyMLDSAMultikey() }),
});

async function guardOf(owner: AgentIdentity, more: Entry = {}, options: Partial<GuardOptions> = {}): Promise<Guard> {
  return new Guard(
    policyFromObject({
      version: 1,
      target: 'acme',
      trust: { roots: [owner.did], keys: { [owner.did]: await pin(owner), ...more.keys } },
      rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }, ...(more.rules ?? [])],
      ...more.policy,
    }),
    { audit: false, log: false, ...options },
  );
}

const act = (signer: Signer, held: unknown) =>
  signer.sign({ intent: { ...READ, resource: 'docs/q3' }, parentCredential: held as never });

describe('one pinned company', () => {
  it('takes its agents and their helpers, with the ordinary calls', async () => {
    const [owner, lead, helper] = await Promise.all([agent(), agent(), agent()]);
    const first = await owner.delegate({ ...READ, to: lead.agentLine });
    const second = await lead.delegate({ ...READ, to: helper, parentCredential: first as never });
    const lines: string[] = [];
    const guard = await guardOf(owner, {}, { log: (line: string) => void lines.push(line) });
    expect((await guard.check(await act(lead.signer, first), CALL)).allowed).toBe(true);
    const decision = await guard.check(await act(helper.signer, grantChain(first as never, second)), CALL);
    expect(decision.allowed).toBe(true);
    expect((decision.passport as Entry).keyNamedBy).toBe(lead.did);
    expect(lines[1]).toContain(`[key named by ${lead.did}]`);
    // Another ML-DSA key gets nowhere: its signer says so before a server does.
    const other = await forged(lead);
    await expect(act(other.signer, first)).rejects.toThrow('the grant names another post-quantum key for this agent');
  });

  it('says what to do about a grant that names no key', async () => {
    const [owner, lead] = await Promise.all([agent(), agent()]);
    const grant = await owner.delegate({ ...READ, to: lead.did });
    expect((grant as Entry).credentialSubject.intent.delegateeKeys).toBeUndefined();
    const lines: string[] = [];
    const guard = await guardOf(owner, {}, { log: (line: string) => void lines.push(line) });
    expect((await guard.check(await act(lead.signer, grant), CALL)).allowed).toBe(false);
    expect(lines[0]).toContain(`a grant does not name the ML-DSA key of ${lead.did}. Have the agent write its line with`);
  });

  it('refuses a line that was cut', async () => {
    const [owner, lead] = await Promise.all([agent(), agent()]);
    await expect(owner.delegate({ ...READ, to: lead.agentLine.slice(0, -8) })).rejects.toThrow();
  });
});

describe('a caller the server names itself', () => {
  async function lent() {
    const [owner, lead, known, last] = await Promise.all([agent(), agent(), agent(), agent()]);
    const borrowed = await forged(known);
    const first = (await owner.delegate({ ...READ, to: lead.agentLine })) as never;
    const below = grantChain(first, await lead.delegate({ ...READ, to: borrowed.line, parentCredential: first }));
    const under = await borrowed.signer.sign({
      intent: { ...READ, delegatee: last.did, delegateeKeys: readAgentLine(last.agentLine).delegateeKeys } as never,
      parentCredential: below as never,
      validSeconds: 600,
    });
    const call = await act(borrowed.signer, below);
    const middle = await act(last.signer, grantChain(below, under));
    const direct = await owner.delegate({ ...READ, to: known.agentLine });
    const honest = () => act(known.signer, direct); // a new call each time: one counts once
    const kept = grantChain(first, await lead.delegate({ ...READ, to: known.agentLine, parentCredential: first }));
    return { owner, known, call, middle, honest, pinned: () => act(known.signer, kept) };
  }

  const allowed = async (guard: Guard, credential: unknown, more: Partial<Call> = {}): Promise<Decision> =>
    guard.check(credential, { ...CALL, ...more });

  it('needs a key of its own, in every part of the policy', async () => {
    const { owner, known, call, middle, honest, pinned } = await lent();
    expect((await allowed(await guardOf(owner), call)).allowed).toBe(true); // nobody names it
    const block = { did: known.did, allow: [{ action: '*', resource: '**' }] };
    for (const more of [
      { rules: [block] },
      { keys: { [known.did]: await pin(known, false) } },
      { policy: { trust: { roots: [owner.did], issuers: [known.did], keys: { [owner.did]: await pin(owner) } } } },
    ]) {
      const guard = await guardOf(owner, more);
      const refused = await allowed(guard, call);
      expect(refused.allowed).toBe(false);
      expect(refused.note).toContain(known.did);
      expect((await allowed(guard, middle)).allowed).toBe(false);
      expect((await allowed(guard, await honest())).allowed).toBe(true);
    }
    const vitals = {
      heartbeat: { vitals: [known.did] },
      freshness: { defaultTier: 'routine', tiers: { routine: { requireSession: false } } },
    };
    // A vitals service needs its own key before the guard starts at all.
    await expect(guardOf(owner, { policy: vitals })).rejects.toThrow(/heartbeat\.vitals: .* has no ML-DSA key/);
    for (const more of [{ rules: [block] }, { policy: vitals }]) {
      const guard = await guardOf(owner, { ...more, keys: { [known.did]: await pin(known) } });
      expect((await allowed(guard, await pinned())).allowed).toBe(true);
      expect((await allowed(guard, call)).allowed).toBe(false);
      expect((await allowed(guard, middle)).allowed).toBe(false);
    }
  });

  it('is told by the adapter, a Hasura role or a SPIFFE object', async () => {
    const { owner, known, call, middle, honest } = await lent();
    const plain = await guardOf(owner);
    expect((await allowed(plain, call, { callersByName: [known.did] })).allowed).toBe(false);
    expect((await allowed(plain, call, { callersByName: [owner.did] })).allowed).toBe(true);

    const refusal = (did: string, peer: unknown) =>
      did === known.did && peer === 'spiffe://a/b' ? undefined : 'another workspace';
    const spiffeIds = (did: string) => (did === known.did ? ['spiffe://a/b'] : []);
    const peer = { peerSpiffeId: 'spiffe://a/b' };
    for (const spiffe of [{ refusal }, { refusal, spiffeIds }] as unknown as Array<GuardOptions['spiffe']>) {
      const guard = await guardOf(owner, {}, { spiffe });
      const refused = await allowed(guard, call, peer);
      expect(refused.allowed).toBe(false);
      expect(refused.note).toContain(spiffe && 'spiffeIds' in spiffe ? 'trust.keys' : 'Add spiffeIds(did)');
      expect((await allowed(guard, middle, peer)).allowed).toBe(false);
      expect((await allowed(guard, await honest(), peer)).allowed).toBe(true);
    }
  });

  it('counts a SPIFFE object that cannot say whom it knows, under a card too', async () => {
    const [owner, lead, helper] = await Promise.all([agent(), agent(), agent()]);
    const jobStore = new MemoryJobStore();
    const card = await owner.jobCard('Read the docs', {
      to: lead, tools: [{ name: 'read', arguments: ['page'] }], target: 'acme', store: jobStore, approve: () => true,
    });
    const { resource } = (card as Entry).credentialSubject.intent;
    const given = await lead.delegate({
      to: helper.agentLine, action: ['read'], target: 'acme', resource, parentCredential: card as never,
    });
    const chain = grantChain(card as never, given);
    const suites = ['eddsa-jcs-2022', 'mldsa44-jcs-2024'];
    const asks = async (spiffe: unknown, keys: Entry, requireSuites = suites) => {
      const guard = await guardOf(
        owner,
        { keys, policy: { credential: { requireSuites } } },
        { spiffe, jobStore } as never,
      );
      const call = await helper.signCall('read', { page: 'q3' }, { parentCredential: chain as never, postQuantum: true });
      return guard.checkCall(call, { peerSpiffeId: 'spiffe://a/b' });
    };
    const refusal = () => undefined;
    const refused = await asks({ refusal }, {});
    expect(refused.allowed).toBe(false);
    expect(refused.note).toContain('Add spiffeIds(did)');
    expect((await asks({ refusal }, { [helper.did]: await pin(helper) })).allowed).toBe(true);
    expect((await asks({ refusal, spiffeIds: () => [] }, {})).allowed).toBe(true);
    // The default policy asks for both signatures, whatever suites it names.
    expect((await asks({ refusal }, {}, ['eddsa-jcs-2022'])).allowed).toBe(false);
  });

  it('a Hasura role for one DID is for that agent alone', async () => {
    const [owner, lead, known] = await Promise.all([agent(), agent(), agent()]);
    const intent = { action: 'hasura.request', target: 'graphql', resource: 'https://api.acme.example/graphql' };
    const first = (await owner.delegate({ ...intent, to: lead.agentLine })) as never;
    const borrowed = await forged(known);
    const chain = grantChain(first, await lead.delegate({ ...intent, to: borrowed.line, parentCredential: first }));
    const header = { 'Vouch-Credential': JSON.stringify(await borrowed.signer.sign({ intent, parentCredential: chain as never })) };
    const guard = await guardOf(owner, { policy: { target: 'graphql' } });
    const hook = (didRoles: Record<string, string>) =>
      new HasuraWebhook(guard, { resource: intent.resource, roles: { didRoles } }).authenticate(header);
    expect((await hook({ [known.did]: 'admin' }))[0]).toBe(false);
    const [ok, session] = await hook({});
    expect(ok).toBe(true);
    expect(session['X-Hasura-Vouch-Key-Named-By']).toBe(lead.did);
  });
});

it('a stricter tier of an agent above the caller holds for the caller', async () => {
  const [owner, strict, below, vitals] = await Promise.all([agent(), agent(), agent(), agent()]);
  const first = (await owner.delegate({ ...READ, to: strict.agentLine })) as never;
  const part = await strict.delegate({ ...READ, to: below.agentLine, parentCredential: first });
  const guard = await guardOf(owner, {
    rules: [{ did: strict.did, allow: [{ action: '*', resource: '**', tier: 'critical' }] }],
    keys: { [vitals.did]: await pin(vitals) },
    policy: {
      heartbeat: { vitals: [vitals.did] },
      freshness: { defaultTier: 'routine', tiers: { routine: { requireSession: false } } },
    },
  });
  const other = await owner.delegate({ ...READ, to: below.agentLine });
  expect((await guard.check(await act(below.signer, grantChain(first, part)), CALL)).allowed).toBe(false);
  expect((await guard.check(await act(below.signer, other), CALL)).allowed).toBe(true);
});

it('the plain verifier says who named the key', async () => {
  const [owner, lead] = await Promise.all([agent(), agent()]);
  const credential = await act(lead.signer, await owner.delegate({ ...READ, to: lead.agentLine }));
  const mldsa = owner.signer.publicKeyMLDSAMultikey();
  const outcome = await verify(credential, undefined, {
    trustedRoot: [owner.did],
    mldsaKeyResolver: (did: string) => (did === owner.did ? mldsa : null),
    replayStore: false,
  });
  expect([outcome.valid, outcome.passport?.keyNamedBy]).toEqual([true, owner.did]);
});
