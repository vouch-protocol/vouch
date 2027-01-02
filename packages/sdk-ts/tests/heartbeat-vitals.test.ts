/**
 * Heartbeats in TypeScript: the shared vectors (test-vectors/heartbeat-vitals
 * and test-vectors/heartbeat-agent) played step by step through the core, with
 * the same answers as the Python reference, then what an attacker would send
 * through the SDK: a changed heartbeat, the same heartbeat twice, another
 * agent's name, a heartbeat to itself, heartbeats out of order.
 */

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { afterEach, describe, expect, it } from 'vitest';

import { AgentIdentity } from '../src/agent';
import { core } from '../src/core';
import { CanaryChain, HeartbeatRefused, HeartbeatSession, Vitals } from '../src/heartbeat';

type Json = Record<string, any>;

function load(dir: string, name: string): Json {
  return JSON.parse(fs.readFileSync(path.join(__dirname, `../../../test-vectors/${dir}/${name}`), 'utf8'));
}

function rules(request: Json): Json {
  try {
    return JSON.parse(core().heartbeatRules(JSON.stringify(request)));
  } catch (e) {
    throw new Error(String((e as Error).message ?? e).replace(/^json error: /, ''));
  }
}

function sha(value: unknown): unknown {
  return typeof value === 'string' ? crypto.createHash('sha256').update(value, 'utf8').digest('hex') : value;
}

function kind(reason: string): string {
  for (const p of ['schema_invalid:', 'canary_chain_error:', 'behavioral_digest_invalid:']) {
    if (reason.startsWith(p)) return p;
  }
  return reason;
}

function sessionView(state: Json | null): Json | null {
  if (!state) return null;
  const out: Json = {};
  for (const [k, v] of Object.entries(state)) {
    if (k === 'last_heartbeat') out.last_heartbeat_sha256 = sha(v);
    else if (k === 'evidence') out.evidence_sha256 = (v as unknown[]).map(sha);
    else out[k] = v;
  }
  return out;
}

function lineageView(view: Json): Json {
  const h = view.head;
  const out: Json = {
    head: h ? { session: h.session, key: h.key, opening_sha256: sha(h.opening ?? null) } : null,
    frozenKeys: view.frozenKeys,
  };
  if (Array.isArray(view.authority) && view.authority.length) out.authority = view.authority;
  return out;
}

function answerView(a: Json, quorum: boolean): Json {
  const pass = a.livePass ? { ...a.livePass } : null;
  if (pass && !quorum) delete pass.id;
  return {
    ok: a.ok,
    reasons: a.reasons.map(kind),
    warnings: a.warnings,
    evidence: a.evidenceText,
    equivocation: a.equivocation,
    lineageHead: a.lineageHead,
    livePass: pass,
  };
}

function expectView(e: Json, quorum: boolean): Json {
  const pass = e.livePass ? { ...e.livePass } : null;
  if (pass && !quorum) delete pass.id;
  return { ...e, reasons: e.reasons.map(kind), livePass: pass };
}

/** What the reference's own vitals service keeps for job passes; the core's gives live passes alone. */
const JOB_PASS_MEMBERS = ['session_key', 'session_mldsa_key', 'job_restart_commitment', 'job_clean'];

function playVitals(c: Json): void {
  const quorum = Array.isArray(c.settings.quorumMembers) && c.settings.quorumMembers.length > 0;
  const settings = { ...c.settings, agentKeys: c.agentKeys, revoked: c.revoked };
  const start: Json = { fn: 'vitalsStart', settings, now: c.steps[0].now, asText: true };
  if (c.journal !== undefined) start.journal = c.journal;
  let vitals = rules(start).vitals;
  const step = (now: string, event: Json): Json => {
    const out = rules({ fn: 'vitalsStep', vitals, now, event });
    vitals = out.vitals;
    return out.answer;
  };
  c.steps.forEach((s: Json, n: number) => {
    const got: Json = {};
    const want: Json = {};
    for (const k of ['expect', 'session', 'lineage']) if (k in s) want[k] = s[k];
    if (want.session) {
      want.session = Object.fromEntries(Object.entries(want.session).filter(([k]) => !JOB_PASS_MEMBERS.includes(k)));
    }
    if (s.event.type === 'heartbeat') {
      got.expect = answerView(step(s.now, s.event), quorum);
      want.expect = expectView(s.expect, quorum);
      let body: Json | null = null;
      try {
        body = JSON.parse(s.event.request);
      } catch {
        body = null;
      }
      if (body && typeof body.subject_did === 'string' && typeof body.session_id === 'string') {
        got.session = sessionView(step(s.now, { type: 'session', did: body.subject_did, sessionId: body.session_id }).session);
        got.lineage = lineageView(step(s.now, { type: 'lineage', did: body.subject_did }));
      }
    } else if (s.event.type === 'authorityState') {
      got.expect = step(s.now, s.event);
    } else {
      got.expect = step(s.now, s.event);
      if (s.event.sessionId) {
        got.session = sessionView(step(s.now, { type: 'session', did: s.event.did, sessionId: s.event.sessionId }).session);
      }
      got.lineage = lineageView(step(s.now, { type: 'lineage', did: s.event.did }));
    }
    expect({ step: n, ...got }).toEqual({ step: n, ...want });
  });
}

describe('the vitals vectors', () => {
  for (const file of ['vector.json', 'both-signatures.json', 'random.json']) {
    const v = load('heartbeat-vitals', file);
    for (const c of v.cases) {
      it(`${file}: ${c.name}`, () => playVitals(c));
    }
  }
});

function sign(seed: Buffer, input: Uint8Array): Uint8Array {
  const key = crypto.createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
    format: 'der',
    type: 'pkcs8',
  });
  return new Uint8Array(crypto.sign(null, input, key));
}

function playAgent(v: Json, c: Json): void {
  const k = v.keys[c.agent.key];
  const seed = Buffer.from(k.seed, 'hex');
  const start: Json = {
    fn: 'agentStart',
    did: c.agent.did,
    publicKey: k.publicKey,
    sessionId: c.agent.sessionId,
    audience: c.agent.audience,
    earlierReveals: c.agent.earlierReveals,
    predecessor: c.agent.predecessor,
    authorityState: c.agent.authorityState,
    asText: true,
    postQuantum: false,
  };
  if (c.lineageStore === 'create') start.lineage = { file: null, create: true };
  if (c.lineageStore === 'missing') start.lineage = { file: null, create: false };
  if (c.lineageStore === 'file') start.lineage = { file: c.lineageFileAtStart, create: false };
  let agent = rules(start).agent;
  let kept: string | null = null;
  let used = 0;
  const step = (event: Json): Json => rules({ fn: 'agentStep', agent, event });
  const signed = (event: Json, good: boolean): Json | null => {
    const out = step(event);
    if (!out.sign) {
      agent = out.agent;
      return null;
    }
    const input = new Uint8Array(Buffer.from(out.sign.signingInput, 'base64'));
    const signature = good ? sign(seed, input) : new Uint8Array(64);
    const done = rules({ fn: 'agentStep', agent: out.agent, event: { type: 'signed', signature: Buffer.from(signature).toString('base64') } });
    agent = done.agent;
    return done.request;
  };
  const build = (now: string, good: boolean): Json | null => {
    const fresh = c.secrets[used++];
    const out = signed({ type: 'build', now, commitment: core().canaryCommitment(fresh), reveal: kept }, good);
    if (good) kept = fresh;
    return out;
  };
  c.steps.forEach((s: Json, n: number) => {
    if (s.do === 'record') {
      agent = step({ type: 'record', actions: s.actions, calls: s.calls, now: s.now ?? null }).agent;
      return;
    }
    let result: Json;
    try {
      switch (s.do) {
        case 'build':
          result = { request: build(s.now, true) };
          break;
        case 'buildFails': {
          let failed = false;
          try {
            build(s.now, false);
          } catch {
            failed = true;
          }
          result = { error: failed };
          break;
        }
        case 'resend':
        case 'openingResend':
          result = { request: signed({ type: s.do, now: s.now }, true) };
          break;
        case 'newSession': {
          const event: Json = { type: 'newSession', sessionId: s.sessionId };
          if (s.follow !== undefined) event.follow = s.follow;
          const out = step(event);
          agent = out.agent;
          kept = null;
          result = { sessionId: out.sessionId };
          break;
        }
        case 'follow':
        case 'confirm':
          agent = step({ type: s.do, sessionId: s.sessionId }).agent;
          result = { error: false };
          break;
        case 'dropAudience':
        case 'adoptAudience': {
          const out = step({ type: s.do, audience: s.audience });
          agent = out.agent;
          result = { changed: out.changed };
          break;
        }
        case 'authorityState':
          agent = step({ type: 'authorityState', state: s.state }).agent;
          result = { error: false };
          break;
        default:
          throw new Error(`unknown step ${s.do}`);
      }
    } catch (e) {
      result = { error: true, message: String((e as Error).message ?? e) };
    }
    const view = JSON.parse(agent);
    const got: Json = { expect: result, intervalIndex: view.intervalIndex };
    if (typeof c.lineageStore === 'string') got.lineageFile = view.lineage?.text ?? null;
    const want: Json = {};
    for (const key of ['expect', 'lineageFile', 'intervalIndex']) if (key in s) want[key] = s[key];
    expect({ step: n, ...got }).toEqual({ step: n, ...want });
  });
  expect(used).toBe(c.secrets.length);
}

describe('the agent vectors', () => {
  const v = load('heartbeat-agent', 'vector.json');
  for (const c of v.cases) it(c.name, () => playAgent(v, c));
});

describe('heartbeats through the SDK', () => {
  const made: AgentIdentity[] = [];
  const agent = async (): Promise<AgentIdentity> => {
    const a = await AgentIdentity.create(undefined, { persist: false });
    made.push(a);
    return a;
  };
  afterEach(() => {
    for (const a of made.splice(0)) a.stopHeartbeats();
  });

  const refused = async (p: Promise<unknown>): Promise<HeartbeatRefused> => {
    try {
      await p;
    } catch (e) {
      expect(e).toBeInstanceOf(HeartbeatRefused);
      return e as HeartbeatRefused;
    }
    throw new Error('expected a refusal');
  };

  it('gives a live pass for a heartbeat, and the next one too', async () => {
    const a = await agent();
    const vitals = new Vitals(await agent());
    const pass = await vitals.check(await a.heartbeat({ to: vitals.did }));
    expect(pass.type).toContain('LivePass');
    expect((pass.credentialSubject as Json).id).toBe(a.did);
    expect(pass.proof).toBeTruthy();
    await vitals.check(await a.heartbeat({ to: vitals.did }));
  });

  it('refuses a changed heartbeat', async () => {
    const a = await agent();
    const vitals = new Vitals(await agent());
    const hb = await a.heartbeat({ to: vitals.did });
    const changed = { ...hb, behavioralDigest: { ...(hb.behavioralDigest as Json), apiCalls: 99 } };
    expect((await refused(vitals.check(changed))).reasons).toEqual(['signature_invalid']);
    const { proof: _proof, ...unsigned } = hb;
    expect((await refused(vitals.check(unsigned))).reasons).toEqual(['signature_missing']);
  });

  it('refuses the same heartbeat twice', async () => {
    const a = await agent();
    const vitals = new Vitals(await agent());
    const hb = await a.heartbeat({ to: vitals.did });
    await vitals.check(hb);
    const e = await refused(vitals.check(hb));
    expect(e.reasons[0]).toMatch(/^stale_interval_index/);
    expect(e.message).toContain('already has a later heartbeat');
  });

  it("refuses a heartbeat under another agent's name", async () => {
    const [a, b] = [await agent(), await agent()];
    const vitals = new Vitals(await agent());
    const hb = await a.heartbeat({ to: vitals.did });
    const e = await refused(vitals.check({ ...hb, subject_did: b.did }));
    expect(e.reasons[0]).toMatch(/^signature_/);
  });

  it('refuses a heartbeat meant for another service, and keeps to the first one', async () => {
    const a = await agent();
    const [one, two] = [new Vitals(await agent()), new Vitals(await agent())];
    const e = await refused(two.check(await a.heartbeat({ to: one.did })));
    expect(e.reasons).toEqual(['audience_mismatch']);
    await expect(a.heartbeat({ to: two.did })).rejects.toThrow(/already sends its heartbeats to/);
  });

  it('never lets an agent be its own vitals service', async () => {
    const a = await agent();
    await expect(a.heartbeat({ to: a.did })).rejects.toThrow(/cannot be its own vitals service/);
    // A heartbeat made by hand under the service's own DID and key.
    const vitals = new Vitals(a);
    const start = rules({
      fn: 'agentStart',
      asText: true,
      postQuantum: false,
      did: a.did,
      publicKey: a.did.slice('did:key:'.length),
      sessionId: 'urn:uuid:00000000-0000-4000-8000-000000000001',
      audience: vitals.did,
    });
    const step = new CanaryChain().next();
    const now = new Date().toISOString().replace(/\.\d+Z$/, 'Z');
    const built = rules({ fn: 'agentStep', agent: start.agent, event: { type: 'build', now, ...step } });
    const signature = await a.signer.signBytes(new Uint8Array(Buffer.from(built.sign.signingInput, 'base64')));
    const done = rules({ fn: 'agentStep', agent: built.agent, event: { type: 'signed', signature: Buffer.from(signature).toString('base64') } });
    expect((await refused(vitals.check(done.request))).reasons).toEqual(['subject_is_vitals']);
  });

  it('refuses heartbeats out of order', async () => {
    const a = await agent();
    const vitals = new Vitals(await agent());
    const session = new HeartbeatSession(a, vitals.did);
    const [first, second, third] = [await session.build(), await session.build(), await session.build()];
    await vitals.check(first);
    await vitals.check(third);
    expect((await refused(vitals.check(second))).reasons[0]).toMatch(/^stale_interval_index/);
  });

  it('lapses a session that missed too many heartbeats', async () => {
    const a = await agent();
    const vitals = new Vitals(await agent(), { settings: { maxMissed: 0 } });
    const session = new HeartbeatSession(a, vitals.did);
    const first = await session.build();
    await session.build();
    const third = await session.build();
    await vitals.check(first);
    expect((await refused(vitals.check(third))).reasons).toEqual(['missed_heartbeats:1>0']);
    expect((await refused(vitals.check(await session.build()))).reasons).toEqual(['session_lapsed']);
  });

  it('keeps a live pass on a timer, and tells about problems', async () => {
    const a = await agent();
    const vitals = new Vitals(await agent());
    await a.startHeartbeats(vitals, { every: 60 });
    expect(a.livePass).not.toBeNull();
    await expect(a.heartbeat({ to: vitals.did })).rejects.toThrow(/run on a timer/);
    a.stopHeartbeats();
    expect(a.livePass).toBeNull();

    const b = await agent();
    const problems: string[] = [];
    await b.startHeartbeats(
      { did: 'did:web:vitals.example.com', send: async () => { throw new Error('no network here'); } },
      { onProblem: (p) => problems.push(p) },
    );
    expect(problems).toHaveLength(1);
    expect(problems[0]).toContain('not delivered');
  });

  // A timer against a service that always gives `answer`: the session id
  // and interval of each heartbeat it was sent.
  const beatsAgainst = async (answer: Record<string, unknown>): Promise<Array<[string, number]>> => {
    const a = await agent();
    const seen: Array<[string, number]> = [];
    const problems: string[] = [];
    await a.startHeartbeats(
      {
        did: 'did:web:vitals.example.com',
        send: async (h) => {
          seen.push([h.session_id as string, h.interval_index as number]);
          return answer;
        },
      },
      { every: 0.03, onProblem: (p) => problems.push(p) },
    );
    await new Promise((r) => setTimeout(r, 140));
    a.stopHeartbeats();
    expect(seen.length).toBeGreaterThanOrEqual(3);
    expect(problems.length).toBe(seen.length);
    return seen;
  };

  it('starts no new session when the canary chain is broken', async () => {
    const seen = await beatsAgainst({ ok: false, reasons: ['canary_chain_broken'] });
    for (const s of seen) expect(s).toEqual(seen[0]);
  });

  it('follows a lapsed session with a new one', async () => {
    const seen = await beatsAgainst({ ok: false, reasons: ['session_lapsed'] });
    expect(seen[1][0]).not.toBe(seen[0][0]);
    for (const s of seen) expect(s[1]).toBe(0);
  });

  it('sends a heartbeat again when an ok answer carries no live pass', async () => {
    const seen = await beatsAgainst({ ok: true, words: { toString: 1 } });
    for (const s of seen) expect(s).toEqual(seen[0]);
  });

  it('takes a live pass only under its one name, livePass', async () => {
    const a = await agent();
    const vitals = new Vitals(await agent());
    await a.startHeartbeats({
      did: vitals.did,
      send: async (h) => {
        const { livePass, ...rest } = await vitals.answer(h);
        return { ...rest, live_pass: livePass };
      },
    });
    expect(a.livePass).toBeNull();
    a.stopHeartbeats();
  });

  it('reads a refusal with odd words or reasons without throwing', () => {
    const e = new HeartbeatRefused({ ok: false, words: { toString: 1 }, reasons: ['too_old', 3] });
    expect(e.message).toBe('The vitals service refused this heartbeat.');
    expect(e.reasons).toEqual(['too_old']);
  });

  it('refuses a timer longer than JavaScript keeps', async () => {
    const a = await agent();
    const vitals = new Vitals(await agent());
    await expect(a.startHeartbeats(vitals, { every: 2 ** 31 })).rejects.toThrow(/every must be at most/);
  });

  it('sends a refused heartbeat again', async () => {
    const seen = await beatsAgainst({ ok: false, reasons: ['request_too_old'] });
    for (const s of seen) expect(s).toEqual(seen[0]);
  });

  it('sends a heartbeat again when the answer cannot be read', async () => {
    const seen = await beatsAgainst({ ok: false, score: BigInt(1) });
    for (const s of seen) expect(s).toEqual(seen[0]);
  });

  it('refuses a canary step that does not follow the chain', async () => {
    const a = await agent();
    const session = new HeartbeatSession(a, 'did:web:vitals.example.com');
    await session.build();
    const chain = new CanaryChain();
    (session as unknown as { chain: CanaryChain }).chain = chain;
    await expect(session.build()).rejects.toThrow(/must show the canary secret/);
    expect(session.intervalIndex).toBe(1);
  });
});
