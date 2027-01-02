/**
 * TypeScript guards on several servers count one job card at one vitals
 * service (a Python `vouch vitals --counter`), the way Python guards do: the
 * same limits across guards, the same refusal codes, a stop that lands after
 * a count still refuses the call before the tool runs, and a counter that
 * cannot be reached refuses every call. A Python guard and a TypeScript guard
 * share one card.
 */
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';

import { AgentIdentity, Guard, MemoryReplayStore, VitalsJobStore, policyFromObject, requireGuard } from '../src/index';
import { issueJobCard, jobCallResource, signJobPause, signJobStop, type JobCheck, type JobTaken } from '../src/job';
import type { CountedCall } from '../src/job-vitals';
import { withRealDefaults } from './pq-defaults-helper';
import { mustHavePythonVitals, pythonVitalsMissing, skipPythonVitals, startPythonVitals, type PythonVitals } from './helpers/vitals-counter';

const TARGET = 'acme-dev';
const BODY = {
  title: 'Look up 2 customers',
  endsIn: 3600,
  lines: [
    { action: 'crm_lookup', different: 'customer_id', max: 2 },
    { action: 'run_tests' },
    { action: 'deploy', ask: true },
  ],
};

type Obj = Record<string, unknown>;

/** A guard's vitals store that holds each call once its count has passed, until `release`. */
class HeldStore extends VitalsJobStore {
  counted: () => void = () => undefined;
  release: Promise<void> = Promise.resolve();

  override async count(check: JobCheck, args: Obj, now: string, call: CountedCall): Promise<JobTaken> {
    const said = await super.count(check, args, now, call);
    if (said.answer === 'allowed') {
      this.counted();
      await this.release;
    }
    return said;
  }
}

/** Both keys of an agent, as a policy's `trust.keys` takes them. */
const pin = async (who: AgentIdentity) => ({
  ed25519: await who.signer.getPublicKeyMultikey(),
  mldsa: who.signer.publicKeyMLDSAMultikey(),
});

type Posting = { post: (path: string, body: Record<string, unknown>) => Promise<Record<string, unknown>> };

let running: PythonVitals | undefined;

describe.runIf(mustHavePythonVitals)('on CI', () => {
  it('has the Python vitals counter these tests run against', () => {
    expect(pythonVitalsMissing).toBeUndefined();
  });
});

// Each test starts a Python vitals service: on a busy machine that takes seconds.
const SLOW = { timeout: 60_000 };

afterEach(async () => {
  await running?.close();
  running = undefined;
});

async function family(bothSignatures = false) {
  const owner = await AgentIdentity.create(undefined, { persist: false });
  const agent = await AgentIdentity.create(undefined, { persist: false });
  running = await startPythonVitals(owner.agentLine, bothSignatures);
  const vitals = running;
  const card = await issueJobCard(owner, agent.agentLine, BODY, { storeId: vitals.storeId, target: TARGET });
  const cardId = String((card.credentialSubject as { intent: { resource: string } }).intent.resource).slice(4);
  const policy = policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { roots: [owner.did], ...(bothSignatures && { keys: { [owner.did]: await pin(owner) } }) },
      checks: { revocation: false },
      rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
      audit: false,
    },
    { env: {} },
  );
  const ran: string[] = [];
  const server = (store: VitalsJobStore = new VitalsJobStore(vitals.url, { vitals: vitals.vitals, storeId: vitals.storeId, mldsaKey: vitals.mldsa ?? undefined })) => {
    // Each guard is a server of its own, with a replay store of its own.
    const guard = new Guard(policy, { replayStore: new MemoryReplayStore(), jobStore: store });
    const tool = (action: string) =>
      requireGuard(
        guard,
        async (a: Obj) => {
          ran.push(`${action} ${JSON.stringify(a)}`);
          return a;
        },
        { action },
      );
    return { guard, store, tool };
  };
  const sign = (action: string, args: Obj) =>
    agent.sign({ intent: { action, target: TARGET, resource: jobCallResource(cardId, args) }, parentCredential: card });
  const held = () => new HeldStore(vitals.url, { vitals: vitals.vitals, storeId: vitals.storeId });
  const stop = async () => {
    const said = await vitals.send({ op: 'stop', stop: await signJobStop(owner, card), card });
    expect(said).toEqual({ ok: true });
  };
  const pause = async (resume?: string) => {
    const word = await signJobPause(owner, card, agent.did, resume ? { pause: resume, resume: true } : {});
    const said = (await vitals.send({ op: resume ? 'resume' : 'pause', word, card })) as { ok: boolean; pause: string };
    expect(said.ok).toBe(true);
    return said.pause;
  };
  return { owner, agent, card, vitals, server, sign, held, stop, pause, ran };
}

async function code(run: Promise<unknown>): Promise<string> {
  try {
    await run;
    return 'allowed';
  } catch (error) {
    return String((error as { decision?: { code?: string } }).decision?.code);
  }
}

async function call(tool: (a: Obj) => Promise<unknown>, sign: (action: string, args: Obj) => Promise<unknown>, action: string, args: Obj = {}) {
  return code(tool({ ...args, credential: await sign(action, args) }));
}

describe.skipIf(skipPythonVitals)('two TypeScript guards count one card at a Python vitals service', SLOW, () => {
  it('keeps one limit across both, and a call counted at one is used at the other', async () => {
    const { server, sign, vitals, ran } = await family();
    const a = server();
    const b = server();
    expect(await call(a.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C1' })).toBe('allowed');
    expect(await call(b.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C2' })).toBe('allowed');
    expect(await call(b.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C1' })).toBe('allowed');
    expect(await call(a.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C3' })).toBe('job_full');
    expect(await call(b.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C4' })).toBe('job_full');
    // One signed call, sent to both servers: counted once.
    const args = { customer_id: 'C2' };
    const credential = await sign('crm_lookup', args);
    expect(await code(a.tool('crm_lookup')({ ...args, credential }))).toBe('allowed');
    expect(await code(b.tool('crm_lookup')({ ...args, credential }))).toBe('job_already_used');
    expect(await call(a.tool('deploy'), sign, 'deploy', { env: 'prod' })).toBe('job_ask');
    expect(ran.filter((r) => r.startsWith('crm_lookup'))).toHaveLength(4);
    const { lines } = (await vitals.send({ op: 'counts' })) as { lines: { values: number }[] };
    expect(lines.map((l) => l.values)).toEqual([2]);
  });

  it('counts calls that carry both signatures, and none that carries one', async () => {
    await withRealDefaults(async () => {
      const { server, sign, agent, card, vitals, ran } = await family(true);
      const { guard, tool } = server();
      const signed = (await sign('crm_lookup', { customer_id: 'C1' })) as { proof: unknown[] };
      expect(signed.proof).toHaveLength(2);
      expect(await code(tool('crm_lookup')({ customer_id: 'C1', credential: signed }))).toBe('allowed');
      // A Python guard at the same counter takes the same agent's next call.
      const args = { customer_id: 'C2' };
      const said = await vitals.send({
        op: 'check', credential: await sign('crm_lookup', args), action: 'crm_lookup', arguments: args,
      });
      expect(said).toEqual({ allowed: true, code: null });
      // One signature is not enough, though the card names the agent's keys.
      const cardId = String((card.credentialSubject as { intent: { resource: string } }).intent.resource).slice(4);
      const one = await agent.sign({
        intent: { action: 'run_tests', target: TARGET, resource: jobCallResource(cardId, {}) },
        parentCredential: card,
        postQuantum: false,
      });
      const refused = await guard.check(one, { action: 'run_tests', target: TARGET, resource: jobCallResource(cardId, {}), arguments: {} });
      expect(refused.allowed).toBe(false);
      expect(refused.note).toContain('Ed25519 alone');
      const { lines } = (await vitals.send({ op: 'counts' })) as { lines: { values: number }[] };
      expect(lines.map((l) => l.values)).toEqual([2]);
      expect(ran).toHaveLength(1);
    });
  });

  it('refuses at both guards a call whose count passed before the stop landed', async () => {
    const { server, sign, held, stop, ran } = await family();
    const a = server(held());
    const b = server(held());
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let passed = 0;
    let bothPassed!: () => void;
    const both = new Promise<void>((resolve) => {
      bothPassed = resolve;
    });
    for (const s of [a.store as HeldStore, b.store as HeldStore]) {
      s.release = gate;
      s.counted = () => {
        passed += 1;
        if (passed === 2) bothPassed();
      };
    }
    const first = call(a.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C1' });
    const second = call(b.tool('run_tests'), sign, 'run_tests');
    await both; // both counts passed
    await stop();
    release();
    expect(await first).toBe('job_stopped');
    expect(await second).toBe('job_stopped');
    expect(ran).toEqual([]);
    // From now on every call is refused at the count.
    for (const s of [a.store as HeldStore, b.store as HeldStore]) s.release = Promise.resolve();
    expect(await call(a.tool('run_tests'), sign, 'run_tests')).toBe('job_stopped');
    expect(await call(b.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C1' })).toBe('job_stopped');
    expect(await (a.store as HeldStore).stillAllowed((await sign('run_tests', {})) as Obj)).toBe(false);
  });

  it('refuses every call, free ones too, while the counter is down, and counts nothing', async () => {
    const { server, sign, vitals, ran } = await family();
    const a = server();
    expect(await call(a.tool('run_tests'), sign, 'run_tests')).toBe('allowed');
    expect(await vitals.send({ op: 'down' })).toEqual({ ok: true });
    expect(await call(a.tool('run_tests'), sign, 'run_tests')).toBe('job_store_unavailable');
    expect(await call(a.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C1' })).toBe('job_store_unavailable');
    expect(await vitals.send({ op: 'up' })).toEqual({ ok: true });
    const { lines } = (await vitals.send({ op: 'counts' })) as { lines: unknown[] };
    expect(lines).toEqual([]);
    expect(await call(a.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C1' })).toBe('allowed');
    expect(ran).toHaveLength(2);
  });

  it('asks again with the same request when an answer is lost, and the counter counts it once', async () => {
    const { vitals, server, sign } = await family();
    const ok = { vitals: vitals.vitals, storeId: vitals.storeId };
    // A real "nothing came back" error, from a store with nothing behind it.
    const nobody = new VitalsJobStore('http://127.0.0.1:1', { ...ok, timeoutMs: 500 }) as unknown as Posting;
    const lost = await nobody.post('/count', {}).catch((error: unknown) => error);
    const store = new VitalsJobStore(vitals.url, ok);
    const posting = store as unknown as Posting;
    const real = posting.post.bind(store);
    const sent: string[] = [];
    posting.post = async (path, body) => {
      const reply = await real(path, body); // the counter counts it ...
      sent.push(path);
      if (path === '/count' && sent.filter((p) => p === '/count').length === 1) throw lost; // ... and the answer is lost
      return reply;
    };
    const { tool } = server(store);
    expect(await call(tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C1' })).toBe('allowed');
    expect(sent.filter((p) => p === '/count')).toHaveLength(2);
    const { lines } = (await vitals.send({ op: 'counts' })) as { lines: { n: number }[] };
    expect(lines.reduce((sum, line) => sum + line.n, 0)).toBe(1);
  });

  it('uses a count answer that came slowly, within the wait, as fresh when it came', async () => {
    const { vitals, server, sign } = await family();
    const store = new VitalsJobStore(vitals.url, { vitals: vitals.vitals, storeId: vitals.storeId, timeoutMs: 15_000 });
    const posting = store as unknown as Posting;
    const real = posting.post.bind(store);
    // Seven seconds on the way: more than the five a guard's clock may be
    // off from the counter's, so the answer is signed seven seconds after
    // the guard asked, and well within the guard's wait.
    posting.post = async (path, body) => {
      if (path === '/count') await new Promise((done) => setTimeout(done, 7_000));
      return real(path, body);
    };
    const { tool } = server(store);
    const started = Date.now();
    expect(await call(tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C1' })).toBe('allowed');
    expect(Date.now() - started).toBeGreaterThanOrEqual(7_000);
  }, 60_000);

  it('refuses every call when something on the way sends a count to the last look', async () => {
    const { vitals, server, sign } = await family();
    // A relay that sends /count on as /still-allowed, which counts nothing.
    const relay = createServer((req, res) => {
      let raw = '';
      req.on('data', (chunk: Buffer) => (raw += chunk.toString()));
      const relayed = async (): Promise<void> => {
        let path = req.url ?? '/';
        let body = JSON.parse(raw) as Record<string, unknown>;
        if (path === '/count') {
          path = '/still-allowed';
          body = { credential: body.credential, nonce: body.nonce };
        }
        const reply = await fetch(vitals.url + path, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        res.writeHead(reply.status, { 'Content-Type': 'application/json' });
        res.end(await reply.text());
      };
      req.on('end', () => {
        relayed().catch(() => {
          res.writeHead(502);
          res.end();
        });
      });
    });
    await new Promise<void>((done) => relay.listen(0, '127.0.0.1', done));
    try {
      const port = (relay.address() as AddressInfo).port;
      const { tool } = server(new VitalsJobStore(`http://127.0.0.1:${port}`, { vitals: vitals.vitals, storeId: vitals.storeId }));
      const codes = new Set<string>();
      for (let n = 0; n < 25; n += 1) codes.add(await call(tool('crm_lookup'), sign, 'crm_lookup', { customer_id: `C${n}` }));
      codes.add(await call(tool('deploy'), sign, 'deploy', { env: 'prod' }));
      expect([...codes]).toEqual(['job_store_unavailable']);
    } finally {
      relay.close();
    }
    const { lines } = (await vitals.send({ op: 'counts' })) as { lines: unknown[] };
    expect(lines).toEqual([]);
  });

  it('refuses a paused agent at every guard, even after its count passed, until the owner lets it go on', async () => {
    const { owner, agent, card, vitals, server, sign, held, pause, ran } = await family();
    const a = server(held());
    const b = server();
    let release!: () => void;
    (a.store as HeldStore).release = new Promise<void>((resolve) => {
      release = resolve;
    });
    let counted!: () => void;
    const passed = new Promise<void>((resolve) => {
      counted = resolve;
    });
    (a.store as HeldStore).counted = counted;
    const first = call(a.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C1' });
    await passed; // its count passed
    const id = await pause();
    release();
    expect(await first).toBe('job_paused');
    expect(await call(b.tool('run_tests'), sign, 'run_tests')).toBe('job_paused');
    expect(await call(b.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C2' })).toBe('job_paused');
    expect(ran).toEqual([]);
    expect(await b.store.lastLook((await sign('run_tests', {})) as Obj)).toBe('paused');
    // The words the guard gives are the core's.
    try {
      await b.tool('run_tests')({ credential: await sign('run_tests', {}) });
      expect.unreachable();
    } catch (error) {
      expect((error as { decision: { reason?: string } }).decision.reason).toBe('agent paused');
    }
    await pause(id);
    expect(await call(b.tool('run_tests'), sign, 'run_tests')).toBe('allowed');
    // Another go-on for the same pause: it was lifted already.
    const word = await signJobPause(owner, card, agent.did, { pause: id, resume: true });
    const said = (await vitals.send({ op: 'resume', word, card })) as { ok: boolean; error?: string };
    expect(said.ok).toBe(false);
    expect(said.error).toContain('resume_refused');
    // Only the owner signs one.
    await expect(signJobPause(agent, card, agent.did, { pause: id, resume: true })).rejects.toThrow();
  });

  it('refuses a call when the counter cannot answer at the last look', async () => {
    const { server, sign, ran } = await family();
    const store = new VitalsJobStore('http://127.0.0.1:1', { vitals: 'did:key:z6Mkhaha', storeId: 'st_x' });
    const a = server();
    a.store.lastLook = () => store.lastLook({});
    expect(await call(a.tool('run_tests'), sign, 'run_tests')).toBe('job_store_unavailable');
    expect(ran).toEqual([]);
  });
});

describe.skipIf(skipPythonVitals)('a Python guard and a TypeScript guard share one card', SLOW, () => {
  it('keeps one limit, one use of each signed call, and one stop', async () => {
    const { server, sign, vitals, stop } = await family();
    const ts = server();
    const python = async (action: string, args: Obj = {}, credential?: unknown) => {
      const said = await vitals.send({ op: 'check', credential: credential ?? (await sign(action, args)), action, arguments: args });
      return said.allowed === true ? 'allowed' : String(said.code);
    };
    expect(await call(ts.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C1' })).toBe('allowed');
    expect(await python('crm_lookup', { customer_id: 'C2' })).toBe('allowed');
    expect(await python('crm_lookup', { customer_id: 'C3' })).toBe('job_full');
    expect(await call(ts.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C3' })).toBe('job_full');
    const args = { customer_id: 'C1' };
    const credential = await sign('crm_lookup', args);
    expect(await python('crm_lookup', args, credential)).toBe('allowed');
    expect(await code(ts.tool('crm_lookup')({ ...args, credential }))).toBe('job_already_used');
    expect(await python('deploy', { env: 'prod' })).toBe('job_ask');
    await stop();
    expect(await python('run_tests')).toBe('job_stopped');
    expect(await call(ts.tool('run_tests'), sign, 'run_tests')).toBe('job_stopped');
  });
});

describe('the vitals store on its own', () => {
  it('takes only https to another machine, and a did:key', () => {
    const ok = { vitals: 'did:key:z6Mkx', storeId: 'st_x' };
    expect(() => new VitalsJobStore('http://vitals.example', ok)).toThrow(/plain http/);
    expect(() => new VitalsJobStore('ftp://127.0.0.1', ok)).toThrow(/not a vitals service address/);
    expect(() => new VitalsJobStore('https://u:p@vitals.example', ok)).toThrow(/user name/);
    expect(() => new VitalsJobStore('https://vitals.example', { ...ok, vitals: 'did:web:x' })).toThrow(/did:key/);
    expect(() => new VitalsJobStore('https://vitals.example', { ...ok, timeoutMs: 0 })).toThrow(/timeoutMs/);
    for (const url of ['http://127.0.0.1:8088', 'http://localhost:1', 'http://[::1]:1', 'https://vitals.example']) {
      expect(new VitalsJobStore(url, ok).countsSignedCalls).toBe(true);
    }
  });

  it('refuses without the signed call, and leaves the owner actions to the owner', () => {
    const store = new VitalsJobStore('http://127.0.0.1:1', { vitals: 'did:key:z6Mkx', storeId: 'st_x' });
    expect(store.take().answer).toBe('unavailable');
    expect(store.free().answer).toBe('unavailable');
    expect(() => store.stop()).toThrow(/vouch revoke/);
    expect(() => store.read()).toThrow(/vouch job approve/);
    expect(() => store.approve()).toThrow(/vouch job approve/);
  });

  it('says unavailable when nothing answers', async () => {
    const store = new VitalsJobStore('http://127.0.0.1:1', { vitals: 'did:key:z6Mkx', storeId: 'st_x', timeoutMs: 500 });
    expect(await store.lastLook({})).toBe('unavailable');
    expect((await store.count({ kind: 'free' }, {}, '2026-01-01T00:00:00Z', { credential: {} })).answer).toBe('unavailable');
  });
});

describe.skipIf(skipPythonVitals)('three servers, one Python and two TypeScript, through an outage and a stop', SLOW, () => {
  it('holds the limit through the counter going down and back, and times the stop at each guard', async () => {
    const { server, sign, vitals, stop } = await family();
    const a = server();
    const b = server();
    const python = async (action: string, args: Obj = {}) => {
      const said = await vitals.send({ op: 'check', credential: await sign(action, args), action, arguments: args });
      return said.allowed === true ? 'allowed' : String(said.code);
    };
    expect(await call(a.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C1' })).toBe('allowed');
    expect(await vitals.send({ op: 'down' })).toEqual({ ok: true });
    for (const guard of [a, b]) {
      expect(await call(guard.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C2' })).toBe('job_store_unavailable');
      expect(await call(guard.tool('run_tests'), sign, 'run_tests')).toBe('job_store_unavailable');
    }
    expect(await python('run_tests')).toBe('job_store_unavailable');
    expect(await vitals.send({ op: 'up' })).toEqual({ ok: true });
    // Back: one more customer fits, at whichever server asks first.
    const after = await Promise.all([
      call(a.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C2' }),
      call(b.tool('crm_lookup'), sign, 'crm_lookup', { customer_id: 'C3' }),
      python('crm_lookup', { customer_id: 'C4' }),
    ]);
    expect(after.filter((c) => c === 'allowed')).toHaveLength(1);
    expect(after.filter((c) => c === 'job_full')).toHaveLength(2);
    const { lines } = (await vitals.send({ op: 'counts' })) as { lines: { values: number }[] };
    expect(lines.map((l) => l.values)).toEqual([2]);
    // The stop: each guard's next call is refused.
    const sent = performance.now();
    await stop();
    const times: Record<string, number> = { stop_confirmed_ms: performance.now() - sent };
    const confirmed = performance.now();
    expect(await python('run_tests')).toBe('job_stopped');
    times.python_refused_after_ms = performance.now() - confirmed;
    expect(await call(a.tool('run_tests'), sign, 'run_tests')).toBe('job_stopped');
    times.typescript1_refused_after_ms = performance.now() - confirmed;
    expect(await call(b.tool('run_tests'), sign, 'run_tests')).toBe('job_stopped');
    times.typescript2_refused_after_ms = performance.now() - confirmed;
    for (const ms of Object.values(times)) expect(ms).toBeLessThan(5_000);
    if (process.env.VOUCH_DRILL_TIMES) {
      const { writeFileSync } = await import('node:fs');
      writeFileSync(process.env.VOUCH_DRILL_TIMES, JSON.stringify(times, null, 2));
    }
  });
});
