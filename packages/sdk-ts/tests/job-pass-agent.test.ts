/**
 * An agent under a card counted at a vitals service asks that service for a
 * job pass naming a session key it keeps in memory, and signs a session proof
 * over each call with that key. Here the vitals service is played by the
 * core's own rules: it reads the request the agent signed and answers with a
 * pass, or with one the agent must not keep.
 */
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import * as readline from 'node:readline';

import { afterEach, describe, expect, it } from 'vitest';

import { AgentIdentity, Guard, MemoryReplayStore, Vitals, VitalsJobStore, policyFromObject, vitalsAt } from '../src/index';
import {
  issueJobCard,
  jobCallResource,
  jobPassContext,
  jobRule,
  jobTime,
  newJobIds,
  sessionKeyOf,
  sessionProofProblem,
  signJobStop,
} from '../src/job';
import { PYTHON, mustHavePythonVitals, skipPythonVitals } from './helpers/vitals-counter';

type Json = Record<string, unknown>;

const running: AgentIdentity[] = [];
afterEach(() => {
  for (const agent of running.splice(0)) agent.stopHeartbeats();
});

async function setUp(answer: (read: Json, vitalsDid: string) => Json) {
  const owner = await AgentIdentity.create(undefined, { persist: false });
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const vitalsAgent = await AgentIdentity.create(undefined, { persist: false });
  const vitals = new Vitals(vitalsAgent);
  const body = {
    title: 'Look up 20 customers',
    endsIn: 3600,
    vitals: vitals.did,
    lines: [{ action: 'crm_lookup', different: 'customer_id', max: 20 }],
  };
  const card = (await issueJobCard(owner, agent.did, body as never, {
    storeId: newJobIds().storeId,
    target: 'acme-dev',
  })) as unknown as Json;
  const asked: Json[] = [];
  const target = {
    did: vitals.did,
    send: (heartbeat: Json) => vitals.answer(heartbeat) as Promise<Json>,
    askJobPass: async (request: Json) => {
      asked.push(request);
      const read = jobRule<Json>('job.passRequestVerify', { request, now: jobTime(), requirePostQuantum: false });
      if (read.ok !== true) return { ok: false, reasons: ['job_pass_request_invalid'] };
      return answer(read, vitals.did);
    },
  };
  await agent.startHeartbeats(target, { every: 30, card });
  running.push(agent);
  return { agent, card, asked, vitals };
}

function honest(read: Json, vitalsDid: string): Json {
  const { livePass } = jobRule<{ livePass: Json }>('job.passBuild', {
    vitals: vitalsDid,
    subject: read.agent,
    sessionId: read.sessionId,
    sessionKey: read.sessionKey,
    card: read.card,
    now: jobTime(),
    validSeconds: 30,
    scope: [],
    decayLambda: 0,
    initialTrust: 1,
    maxTtl: 30,
  });
  return { ok: true, jobPass: livePass };
}

describe('the job pass', () => {
  it('is asked for with a request the agent signed, for its card and session key', async () => {
    const { agent, card, asked } = await setUp(honest);
    const pass = await agent.jobPass();
    expect(pass).not.toBeNull();
    const subject = pass!.credentialSubject as Json;
    expect(subject.id).toBe(agent.did);
    expect(subject.job).toBe(jobPassContext(card)!.cardDigest);
    // It is kept while it lasts: one request only.
    expect(await agent.jobPass()).toEqual(pass);
    expect(asked).toHaveLength(1);
    const read = jobRule<Json>('job.passRequestVerify', { request: asked[0], now: jobTime(), requirePostQuantum: false });
    expect(read).toMatchObject({ ok: true, agent: agent.did, sessionKey: subject.sessionKey });
  });

  it('is not kept when it names another session key, card or vitals service', async () => {
    const wrongs: Array<(p: Json) => void> = [
      (p) => ((p.credentialSubject as Json).sessionKey = sessionKeyOf(new Uint8Array(32).fill(7))),
      (p) => ((p.credentialSubject as Json).job = 'uSomeOtherCard'),
      (p) => (p.issuer = ['did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK']),
      (p) => ((p.credentialSubject as Json).id = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK'),
    ];
    for (const wrong of wrongs) {
      const { agent } = await setUp((read, did) => {
        const answer = honest(read, did);
        wrong(answer.jobPass as Json);
        return answer;
      });
      expect(await agent.jobPass()).toBeNull();
    }
  });

  it('is null with no card, or a sender that cannot ask for one', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const vitals = new Vitals(await AgentIdentity.create(undefined, { persist: false }));
    await agent.startHeartbeats(vitals);
    running.push(agent);
    expect(await agent.jobPass()).toBeNull();
  });
});

describe('the session key', () => {
  it('is named in the opening heartbeat, and a restart gets a new one', async () => {
    const sent: Json[] = [];
    const { agent, vitals, card } = await setUp(honest);
    const first = (await agent.jobPass())!.credentialSubject as Json;
    agent.stopHeartbeats();
    const target = {
      did: vitals.did,
      send: (heartbeat: Json) => {
        sent.push(heartbeat);
        return vitals.answer(heartbeat) as Promise<Json>;
      },
      askJobPass: async (request: Json) => {
        const read = jobRule<Json>('job.passRequestVerify', { request, now: jobTime(), requirePostQuantum: false });
        return honest(read, vitals.did);
      },
    };
    await agent.startHeartbeats(target, { every: 30, card });
    running.push(agent);
    const opening = sent[0];
    const second = (await agent.jobPass())!.credentialSubject as Json;
    expect(opening.sessionKey).toBe(second.sessionKey);
    expect(second.sessionKey).not.toBe(first.sessionKey);
    expect(typeof opening.restartCommitment).toBe('string');
    // It follows the session it stopped, and shows that session's restart secret.
    expect(opening.predecessor).toEqual({ session: first.sessionId });
    expect(typeof opening.predecessorReveal).toBe('string');
  });
});

describe('the session proof', () => {
  it('is made by the session key the job pass names', async () => {
    const { agent } = await setUp(honest);
    const pass = await agent.jobPass();
    const call = { type: ['VerifiableCredential'], issuer: agent.did, credentialSubject: { id: agent.did } };
    const proof = agent.sessionProof(call);
    const key = (pass!.credentialSubject as Json).sessionKey as string;
    expect(sessionProofProblem(proof, call, key, jobTime())).toBeNull();
    expect(sessionProofProblem(proof, { ...call, issuer: 'x' }, key, jobTime())).not.toBeNull();
  });

  it('is null before the heartbeats start', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    expect(agent.sessionProof({})).toBeNull();
  });
});

describe('vitalsAt', () => {
  it('pins a did:key vitals service at an http address', () => {
    const did = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
    expect(vitalsAt('http://127.0.0.1:8090/heartbeat', did).did).toBe(did);
    expect(() => vitalsAt('ftp://x', did)).toThrow();
    expect(() => vitalsAt('http://x', 'did:web:x')).toThrow();
  });
});

/** The Python vitals service of `helpers/vitals_job_pass.py`, trusting `owner`. */
async function pythonVitals(owner: string): Promise<{ url: string; vitals: string; close: () => void }> {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-job-pass-home-'));
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PYTHONPATH: path.resolve(__dirname, '..', '..', '..'),
    HOME: home,
    VOUCH_DIR: path.join(home, '.vouch'),
  };
  for (const name of ['VOUCH_KEY', 'VOUCH_DID', 'VOUCH_GRANT', 'VOUCH_POLICY']) delete env[name];
  const child = spawn(PYTHON, [path.join(__dirname, 'helpers', 'vitals_job_pass.py'), owner], { env });
  let stderr = '';
  child.stderr.on('data', (chunk) => (stderr += String(chunk)));
  const first = await new Promise<string>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`the Python vitals service said nothing: ${stderr}`)), 60_000);
    readline.createInterface({ input: child.stdout }).once('line', (line) => {
      clearTimeout(timer);
      resolve(line);
    });
  });
  const started = JSON.parse(first) as { url: string; vitals: string };
  return {
    ...started,
    close: () => {
      child.stdin.end();
      fs.rmSync(home, { recursive: true, force: true });
    },
  };
}

describe.skipIf(skipPythonVitals && !mustHavePythonVitals)('a TypeScript agent at a Python vitals service', { timeout: 120_000 }, () => {
  it('gets job passes, and the counter takes 20 of 100 lookups, 1 of 20 emails, then one stop', async () => {
    const owner = await AgentIdentity.create(undefined, { persist: false });
    const lead = await AgentIdentity.create(undefined, { persist: false });
    const vitals = await pythonVitals(owner.did);
    try {
      const body = {
        title: 'Look up 20 customers, email Asha',
        endsIn: 3600,
        vitals: vitals.vitals,
        lines: [
          { action: 'run_tests' },
          { action: 'crm_lookup', different: 'customer_id', max: 20 },
          { action: 'send_email', max: 1, where: { to: { value: 'asha@acme.com' } } },
        ],
      };
      const card = (await issueJobCard(owner, lead.did, body as never, {
        storeId: newJobIds().storeId,
        target: 'acme-dev',
      })) as unknown as Json;
      const cardId = String((card.credentialSubject as { intent: { resource: string } }).intent.resource).slice(4);
      // One agent here: the family's shared count is tested in Python.
      const agents: Array<{ agent: AgentIdentity; chain: unknown }> = [{ agent: lead, chain: card }];
      for (const { agent } of agents) {
        await agent.startHeartbeats(vitalsAt(vitals.url, vitals.vitals), { every: 30, card });
        running.push(agent);
        expect(await agent.jobPass()).not.toBeNull();
      }
      const policy = policyFromObject(
        {
          version: 1,
          target: 'acme-dev',
          trust: { roots: [owner.did] },
          checks: { revocation: false },
          rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
          audit: false,
        },
        { env: {} },
      );
      const guards = [0, 1, 2].map(
        () =>
          new Guard(policy, {
            replayStore: new MemoryReplayStore(),
            jobStore: new VitalsJobStore(vitals.url, { vitals: vitals.vitals, storeId: vitals.vitals }),
          }),
      );
      const call = async (n: number, action: string, args: Json) => {
        const { agent, chain } = agents[n % agents.length];
        const resource = jobCallResource(cardId, args);
        const credential = (await agent.sign({
          intent: { action, target: 'acme-dev', resource },
          parentCredential: chain,
        } as never)) as unknown as Json;
        return guards[n % 3].check(credential, {
          action,
          resource,
          arguments: args,
          livePass: await agent.jobPass(),
          sessionProof: agent.sessionProof(credential),
        });
      };
      // An honest agent stops asking on a line once it is told the line is
      // full: three calls on it after that, with any arguments, would pause
      // it (the counter's rule).
      let allowed = 0;
      for (let n = 0; n < 100; n++) {
        const said = await call(n, 'crm_lookup', { customer_id: `C${n}` });
        if (said.allowed) allowed++;
        else if (said.code === 'job_full') break;
      }
      expect(allowed).toBe(20);
      let emails = 0;
      for (let n = 0; n < 20; n++) {
        const said = await call(n, 'send_email', { to: 'asha@acme.com' });
        if (said.allowed) emails++;
        else if (said.code === 'job_full') break;
      }
      expect(emails).toBe(1);
      expect((await call(1, 'run_tests', {})).allowed).toBe(true);
      // Honest restarts keep job passes: no freeze.
      for (let n = 0; n < 3; n++) {
        lead.stopHeartbeats();
        await lead.startHeartbeats(vitalsAt(vitals.url, vitals.vitals), { every: 30, card });
        expect(await lead.jobPass()).not.toBeNull();
      }
      // The owner's stop reaches every agent of the family.
      const stop = await signJobStop(owner, card as never);
      const stopped = await fetch(`${vitals.url}/stop`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ stop, card }),
      });
      expect(stopped.status).toBe(200);
      const held = await call(0, 'run_tests', {});
      expect(held).toMatchObject({ allowed: false, code: 'job_stopped' });
      // With no job pass at all, the refusal says the same.
      const { agent, chain } = agents[0];
      const resource = jobCallResource(cardId, {});
      const credential = (await agent.sign({
        intent: { action: 'run_tests', target: 'acme-dev', resource },
        parentCredential: chain,
      } as never)) as unknown as Json;
      const refused = await guards[1].check(credential, {
        action: 'run_tests',
        resource,
        arguments: {},
        sessionProof: agent.sessionProof(credential),
      } as never);
      expect([refused.code, refused.reason, refused.detail]).toEqual([held.code, held.reason, held.detail]);
    } finally {
      vitals.close();
    }
  });
});
