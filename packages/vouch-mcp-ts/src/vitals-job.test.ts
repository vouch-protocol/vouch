/**
 * A guarded MCP server whose job card is counted at a vitals service (a
 * Python `vouch vitals --counter`), on both lines of the MCP SDK: two servers
 * keep one limit, a stop that lands after a call's count still keeps its
 * tool from running, and a counter that cannot be reached refuses every
 * call, with the same refusal codes as every other guard.
 */

import { Client as ClientOne } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport as MemoryOne } from '@modelcontextprotocol/sdk/inMemory.js';
import { Client as ClientTwo } from '@modelcontextprotocol/client';
import { InMemoryTransport as MemoryTwo } from '@modelcontextprotocol/server';
import {
  AgentIdentity,
  Guard,
  MemoryReplayStore,
  VitalsJobStore,
  jobCallResource,
  policyFromObject,
  signJobStop,
  type JobCheck,
  type JobTaken,
} from '@vouch-protocol-official/sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { issueJobCard } from '../../sdk-ts/src/job';
import type { CountedCall } from '../../sdk-ts/src/job-vitals';
import { mustHavePythonVitals, pythonVitalsMissing, skipPythonVitals, startPythonVitals, type PythonVitals } from '../../sdk-ts/tests/helpers/vitals-counter';
import * as one from './index.js';
import * as two from './server.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
type Obj = Record<string, unknown>;

const TARGET = 'acme-dev';
const BODY = {
  title: 'Look up 2 customers',
  endsIn: 3600,
  lines: [{ action: 'run_tests' }, { action: 'crm_lookup', different: 'customer_id', max: 2 }],
};

const LINES = [
  {
    line: '1.x',
    entry: one as Any,
    connect: async (server: Any) => {
      const [clientSide, serverSide] = MemoryOne.createLinkedPair();
      await server.connect(serverSide);
      const client = new ClientOne({ name: 'c', version: '1.0.0' });
      await client.connect(clientSide);
      return client as Any;
    },
  },
  {
    line: '2.x',
    entry: two as Any,
    connect: async (server: Any) => {
      const [clientSide, serverSide] = MemoryTwo.createLinkedPair();
      await server.connect(serverSide);
      const client = new ClientTwo({ name: 'c', version: '1.0.0' });
      await client.connect(clientSide);
      return client as Any;
    },
  },
];

/** A vitals store that holds each call once its count has passed, until `release`. */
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

let running: PythonVitals | undefined;

describe.runIf(mustHavePythonVitals)('on CI', () => {
  it('has the Python vitals counter these tests run against', () => {
    expect(pythonVitalsMissing).toBeUndefined();
  });
});

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});

afterEach(async () => {
  await running?.close();
  running = undefined;
});

async function job() {
  const owner = await AgentIdentity.create(undefined, { persist: false });
  const agent = await AgentIdentity.create(undefined, { persist: false });
  running = await startPythonVitals(owner.did);
  const vitals = running;
  const card = await issueJobCard(owner, agent.did, BODY as never, { storeId: vitals.storeId, target: TARGET });
  const cardId = String((card.credentialSubject as { intent: { resource: string } }).intent.resource).slice(4);
  const policy = policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { roots: [owner.did] },
      checks: { revocation: false },
      rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
      audit: false,
    },
    { env: {} },
  );
  const sign = (action: string, args: Obj) =>
    agent.sign({ intent: { action, target: TARGET, resource: jobCallResource(cardId, args) }, parentCredential: card });
  const store = () => new HeldStore(vitals.url, { vitals: vitals.vitals, storeId: vitals.storeId });
  const stop = async () => expect(await vitals.send({ op: 'stop', stop: await signJobStop(owner, card), card })).toEqual({ ok: true });
  return { policy, sign, store, stop, vitals };
}

/** A guarded MCP server counting at `jobStore`, its client, and what ran. */
async function serve(entry: Any, connect: (s: Any) => Promise<Any>, policy: Any, jobStore: VitalsJobStore, ran: string[]) {
  const guard = new Guard(policy, { replayStore: new MemoryReplayStore(), jobStore });
  const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard });
  for (const tool of ['run_tests', 'crm_lookup']) {
    server.registerTool(tool, { inputSchema: { customer_id: z.string().optional() } }, async (args: Obj) => {
      ran.push(`${tool} ${JSON.stringify(args)}`);
      return { content: [{ type: 'text', text: 'ran' }] };
    });
  }
  return connect(server);
}

async function code(client: Any, sign: (a: string, args: Obj) => Promise<unknown>, name: string, args: Obj = {}): Promise<string> {
  const result = await client.callTool({ name, arguments: args, _meta: { [one.CREDENTIAL_META_KEY]: await sign(name, args) } });
  if (!result.isError) return 'allowed';
  const said = (result.content ?? []).map((c: { text?: string }) => c.text ?? '').join('');
  return String(JSON.parse(said.slice(said.indexOf('{'))).code);
}

// Each test starts a Python vitals service: on a busy machine that takes seconds.
const SLOW = { timeout: 60_000 };

describe.skipIf(skipPythonVitals).each(LINES)('mcp-guard counting at a vitals service ($line)', ({ entry, connect }) => {
  it('keeps one limit across two servers', async () => {
    const { policy, sign, store } = await job();
    const ran: string[] = [];
    const a = await serve(entry, connect, policy, store(), ran);
    const b = await serve(entry, connect, policy, store(), ran);
    expect(await code(a, sign, 'crm_lookup', { customer_id: 'C1' })).toBe('allowed');
    expect(await code(b, sign, 'crm_lookup', { customer_id: 'C2' })).toBe('allowed');
    expect(await code(b, sign, 'crm_lookup', { customer_id: 'C3' })).toBe('job_full');
    expect(await code(a, sign, 'crm_lookup', { customer_id: 'C3' })).toBe('job_full');
    expect(ran).toHaveLength(2);
    await a.close();
    await b.close();
  }, SLOW);

  it('never runs a tool whose count passed before the stop landed, at either server', async () => {
    const { policy, sign, store, stop } = await job();
    const ran: string[] = [];
    const held = [store(), store()];
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let passed = 0;
    let bothPassed!: () => void;
    const both = new Promise<void>((resolve) => {
      bothPassed = resolve;
    });
    for (const s of held) {
      s.release = gate;
      s.counted = () => {
        passed += 1;
        if (passed === 2) bothPassed();
      };
    }
    const a = await serve(entry, connect, policy, held[0], ran);
    const b = await serve(entry, connect, policy, held[1], ran);
    const first = code(a, sign, 'crm_lookup', { customer_id: 'C1' });
    const second = code(b, sign, 'run_tests');
    await both;
    await stop();
    release();
    expect(await first).toBe('job_stopped');
    expect(await second).toBe('job_stopped');
    expect(ran).toEqual([]);
    await a.close();
    await b.close();
  }, SLOW);

  it('refuses every call while the counter is down', async () => {
    const { policy, sign, store, vitals } = await job();
    const ran: string[] = [];
    const a = await serve(entry, connect, policy, store(), ran);
    expect(await code(a, sign, 'run_tests')).toBe('allowed');
    await vitals.send({ op: 'down' });
    expect(await code(a, sign, 'run_tests')).toBe('job_store_unavailable');
    expect(await code(a, sign, 'crm_lookup', { customer_id: 'C1' })).toBe('job_store_unavailable');
    expect(ran).toHaveLength(1);
    await a.close();
  }, SLOW);
});
