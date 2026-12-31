/**
 * Calls under a job card at a guarded MCP server, on both lines of the MCP
 * SDK. The guard counts each call through the core, in the folder store by
 * default or in a store it is given; a call off the card, over a limit or
 * with look-alike arguments is refused with the core's words and never runs;
 * and a refused call uses no slot and no yes.
 *
 * The shared vectors (test-vectors/job/wire.json and edge.json) are played as
 * real MCP calls, each at a moment inside its credential's window.
 */

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { Client as ClientOne } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport as MemoryOne } from '@modelcontextprotocol/sdk/inMemory.js';
import { Server as LowServer } from '@modelcontextprotocol/sdk/server/index.js';
import { McpServer as SdkOne } from '@modelcontextprotocol/sdk/server/mcp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { Client as ClientTwo } from '@modelcontextprotocol/client';
import { InMemoryTransport as MemoryTwo } from '@modelcontextprotocol/server';
import {
  AgentIdentity,
  FileJobStore,
  Guard,
  MemoryJobStore,
  MemoryReplayStore,
  PolicyError,
  jobCallResource,
  newJobIds,
  policyFromObject,
  signJobApproval,
  type JobStore,
} from '@vouch-protocol-official/sdk';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { attachSignature, prepareProof } from '../../sdk-ts/src/data-integrity';
import { issueJobCard } from '../../sdk-ts/src/job';
import * as one from './index.js';
import * as two from './server.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;
type Obj = Record<string, unknown>;

const TARGET = 'acme-dev';
const vectors = path.join(__dirname, '../../../test-vectors/job');
const WIRE = JSON.parse(fs.readFileSync(path.join(vectors, 'wire.json'), 'utf8'));
const EDGE = JSON.parse(fs.readFileSync(path.join(vectors, 'edge.json'), 'utf8'));

const BODY = {
  title: 'Look up 2 customers and email Asha',
  endsIn: 3600,
  lines: [
    { action: 'run_tests' },
    { action: 'crm_lookup', different: 'customer_id', max: 2 },
    { action: 'send_email', max: 1, where: { to: { value: 'asha@acme.com' } } },
    { action: 'deploy', ask: true },
  ],
};

const LINES = [
  {
    line: '1.x',
    entry: one as Any,
    Sdk: SdkOne as Any,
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
    Sdk: undefined,
    connect: async (server: Any) => {
      const [clientSide, serverSide] = MemoryTwo.createLinkedPair();
      await server.connect(serverSide);
      const client = new ClientTwo({ name: 'c', version: '1.0.0' });
      await client.connect(clientSide);
      return client as Any;
    },
  },
];

let vouchDir: string;
const savedDir = process.env.VOUCH_DIR;

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  vouchDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-mcp-job-'));
  fs.chmodSync(vouchDir, 0o700);
  process.env.VOUCH_DIR = path.join(vouchDir, '.vouch');
});

afterEach(() => {
  if (savedDir === undefined) delete process.env.VOUCH_DIR;
  else process.env.VOUCH_DIR = savedDir;
  fs.rmSync(vouchDir, { recursive: true, force: true });
});

function policyFor(owner: string): ReturnType<typeof policyFromObject> {
  return policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { roots: [owner] },
      checks: { revocation: false },
      rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
      audit: false,
    },
    { env: {} },
  );
}

/** What the tools of a job run with: every argument a vector or test sends, none required. */
const SHAPE = {
  customer_id: z.string().optional(),
  customerId: z.string().optional(),
  customerid: z.string().optional(),
  to: z.string().optional(),
  To: z.string().optional(),
  env: z.string().optional(),
  path: z.string().optional(),
};
const TOOLS = ['crm_lookup', 'crm', 'send_email', 'deploy', 'run_tests', 'read_file', 'payroll'];

/** A guarded server with the job's tools, and what ran. */
function serverFor(entry: Any, options: Obj, ran: string[]): Any {
  const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, options);
  for (const tool of TOOLS) {
    server.registerTool(tool, { inputSchema: SHAPE }, async (args: Obj) => {
      ran.push(`${tool} ${JSON.stringify(args)}`);
      return { content: [{ type: 'text', text: 'ran' }] };
    });
  }
  return server;
}

function refusal(result: Any): Obj | undefined {
  if (!result.isError) return undefined;
  const said = (result.content ?? []).map((c: { text?: string }) => c.text ?? '').join('');
  return JSON.parse(said.slice(said.indexOf('{')));
}

const callTool = (client: Any, name: string, args: Obj, credential: unknown) =>
  client.callTool({ name, arguments: args, _meta: { [one.CREDENTIAL_META_KEY]: credential } });

/** An owner, an agent and a card counted at `store`, with a way to sign calls under it. */
async function job(store: JobStore, body: Obj = BODY) {
  const owner = await AgentIdentity.create(undefined, { persist: false });
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const card = await issueJobCard(owner, agent.did, body as never, { storeId: store.storeId, target: TARGET });
  const cardId = String((card.credentialSubject as { intent: { resource: string } }).intent.resource).slice(4);
  const sign = (action: string, args: Obj, under: unknown = card) =>
    agent.sign({ intent: { action, target: TARGET, resource: jobCallResource(cardId, args) }, parentCredential: under as never });
  /** A credential the agent signs by hand, past its own SDK's checks: what a rogue agent can send. */
  const forge = async (credential: unknown, change: (c: Any) => void): Promise<Obj> => {
    const c = JSON.parse(JSON.stringify(credential));
    delete c.proof;
    change(c);
    const signer = agent.signer;
    const { proof, signingInput } = prepareProof(c, { verificationMethod: signer.verificationMethodId(), created: new Date(String(c.validFrom)) });
    return { ...c, proof: attachSignature(proof, await signer.signBytes(signingInput)) };
  };
  return { owner, agent, card, cardId, sign, forge, policy: policyFor(owner.did) };
}

describe.each(LINES)('the shared vectors as MCP calls ($line)', ({ entry, connect }) => {
  it.each(WIRE.check.map((c: Obj, i: number) => [i, c]) as [number, Any][])('wire check %i', async (_i: number, c: Any) => {
    const owner = c.credential.credentialSubject.delegationChain[0].parentCredential.issuer;
    const at = new Date(Date.parse(c.credential.validFrom) + 60_000);
    const store = new MemoryJobStore(c.storeId, '');
    const guard = new Guard(policyFor(owner), { replayStore: new MemoryReplayStore(), jobStore: store, now: () => at });
    const ran: string[] = [];
    const client = await connect(serverFor(entry, { guard }, ran));
    const result = await callTool(client, c.call.action, c.call.arguments, c.credential);
    const said = refusal(result);
    if (c.check.kind === 'refused' && /letter case/.test(c.check.refusal.detail)) {
      // Arguments the core cannot name cannot make the credential's
      // resource either, so the guard refuses them one step earlier.
      expect(said?.reason).toBe('credential does not match request');
      expect(ran).toEqual([]);
    } else if (c.check.kind === 'refused') {
      expect(said?.reason).toBe(c.check.refusal.reason);
      expect(said?.detail).toBe(c.check.refusal.detail);
      expect(ran).toEqual([]);
    } else if (c.check.kind === 'ask') {
      expect(said?.code).toBe('job_ask');
      expect(ran).toEqual([]);
      expect(store.read().requests.map((r) => r.kind)).toEqual(['ask']);
    } else {
      expect(said).toBeUndefined();
      expect(ran).toHaveLength(1);
    }
    await client.close();
  });

  it('plays the edge vector at the hub and at each device', async () => {
    const card = EDGE.card;
    const at = new Date(Date.parse(EDGE.steps[0].credential.validFrom) + 60_000);
    const stores = new Map<string, MemoryJobStore>();
    const clients = new Map<string, Any>();
    const ran: string[] = [];
    // Two clocks, as on a device: the guard's (the guard's own `now`) reads
    // the signed calls, which end at 10:05, and the counter's reads the
    // owner's yes, which starts at 10:10. The counter keeps the vector's time
    // for each step, so every step runs, the yes included.
    let counterNow = '';
    const clientAt = async (id: string): Promise<Any> => {
      if (!clients.has(id)) {
        const store = new MemoryJobStore(id, '');
        stores.set(id, store);
        const counted: JobStore = {
          storeId: store.storeId,
          take: (check, args) => store.take(check, args, counterNow),
          free: (check) => store.free(check),
          stop: (...given) => store.stop(...given),
          read: () => store.read(),
          approve: (...given) => store.approve(...given),
        };
        const guard = new Guard(policyFor(card.issuer), { replayStore: new MemoryReplayStore(), jobStore: counted, now: () => at });
        clients.set(id, await connect(serverFor(entry, { guard }, ran)));
      }
      return clients.get(id);
    };
    for (const [i, step] of (EDGE.steps as Any[]).entries()) {
      const client = await clientAt(step.store);
      for (const event of EDGE.events) {
        if (event.after !== i) continue;
        if (event.kind === 'approve') stores.get(event.store)!.approve(event.n, event.approval, card, event.now);
        else stores.get(event.store)!.stop(event.stop, event.card ?? card, event.now);
      }
      counterNow = step.now;
      const before = ran.length;
      const said = refusal(await callTool(client, step.call.action, step.call.arguments, step.credential));
      expect(said?.code, `step ${i}: ${step.what}`).toBe(step.answer.allowed ? undefined : step.answer.code);
      expect(ran.length - before, `step ${i}: ${step.what}`).toBe(step.answer.allowed ? 1 : 0);
    }
    for (const id of EDGE.alone) expect(stores.get(id)!.read()).toEqual(EDGE.end[id]);
    expect(stores.get(EDGE.hub)!.read().lines).toEqual(EDGE.end[EDGE.hub].lines);
    for (const client of clients.values()) await client.close();
  });
});

describe.each(LINES)('a guarded server counts job calls ($line)', ({ entry, connect }) => {
  async function setUp(options: { store?: JobStore; folder?: boolean } = {}) {
    const store = options.store ?? (options.folder ? new FileJobStore(newJobIds().storeId, { create: true }) : new MemoryJobStore());
    const j = await job(store);
    const ran: string[] = [];
    const guardOptions = options.folder ? {} : { jobStore: store };
    const guard = new Guard(j.policy, { replayStore: new MemoryReplayStore(), ...guardOptions });
    const client = await connect(serverFor(entry, { guard }, ran));
    const call = async (action: string, args: Obj, signed: Obj = args, under?: unknown) =>
      refusal(await callTool(client, action, args, await j.sign(action, signed, under)));
    return { ...j, store, ran, client, call };
  }

  it('counts in the folder store the card names, by default', async () => {
    const { store, ran, call, client } = await setUp({ folder: true });
    expect(await call('crm_lookup', { customer_id: 'C1' })).toBeUndefined();
    expect(await call('crm_lookup', { customer_id: 'C2' })).toBeUndefined();
    expect((await call('crm_lookup', { customer_id: 'C3' }))?.code).toBe('job_full');
    expect(ran).toHaveLength(2);
    expect(store.read().lines.map((l) => l.values)).toEqual([2]);
    expect(fs.existsSync(path.join(process.env.VOUCH_DIR as string, 'jobs', store.storeId, 'store.json'))).toBe(true);
    await client.close();
  });

  it('refuses a call off the card, and never runs it', async () => {
    const { ran, call, sign, forge, cardId, store, client } = await setUp();
    // Its own SDK will not sign an action the card does not name: signed by hand.
    const payroll = await forge(await sign('run_tests', {}), (c) => {
      c.credentialSubject.intent.action = 'payroll';
      c.credentialSubject.intent.resource = jobCallResource(cardId, {});
    });
    const off = refusal(await callTool(client, 'payroll', {}, payroll));
    expect(off?.code).toBe('scope_exceeds_parent');
    // An action on the card with a value its rule does not allow.
    const said = await call('send_email', { to: 'eve@evil.example' });
    expect(said?.code).toBe('job_outside');
    expect(said?.reason).toBe('outside the job card');
    expect(ran).toEqual([]);
    expect(store.read().lines).toEqual([]);
    await client.close();
  });

  it('refuses a value that only looks like the one the card allows', async () => {
    const { ran, call, store, client } = await setUp();
    // The first letter is a Cyrillic a.
    const said = await call('send_email', { to: '\u0430sha@acme.com' });
    expect(said?.code).toBe('job_outside');
    expect(said?.reason).toBe('outside the job card');
    expect(ran).toEqual([]);
    expect(store.read().lines).toEqual([]);
    await client.close();
  });

  it('refuses a call over the limit with the plain count, and files one request', async () => {
    const { ran, call, store, client } = await setUp();
    expect(await call('send_email', { to: 'asha@acme.com' })).toBeUndefined();
    const said = await call('send_email', { to: 'asha@acme.com' });
    expect(said?.code).toBe('job_full');
    expect(String(said?.detail)).toContain('1 of 1 calls to send_email used');
    expect(ran).toHaveLength(1);
    expect(store.read().requests.map((r) => r.kind)).toEqual(['full']);
    await client.close();
  });

  it('lets an approved call go once, and refuses the approval used again', async () => {
    const { ran, call, store, owner, card, client } = await setUp();
    expect((await call('deploy', { env: 'prod' }))?.code).toBe('job_ask');
    const request = store.read().requests[0];
    store.approve(1, await signJobApproval(owner, card, request), card);
    expect(await call('deploy', { env: 'prod' })).toBeUndefined();
    expect((await call('deploy', { env: 'prod' }))?.code).toBe('job_ask');
    expect(ran).toEqual(['deploy {"env":"prod"}']);
    await client.close();
  });

  it('refuses a call under a tampered card, and counts nothing', async () => {
    const { ran, sign, forge, store, client } = await setUp();
    const args = { customer_id: 'C1' };
    const credential = await forge(await sign('crm_lookup', args), (c) => {
      const card = c.credentialSubject.delegationChain[0].parentCredential;
      card.credentialSubject.intent.policy.job.lines.find((l: Any) => l.action === 'crm_lookup').max = 1000;
    });
    const said = refusal(await callTool(client, 'crm_lookup', args, credential));
    expect(said?.reason).toBe('credential did not verify');
    expect(ran).toEqual([]);
    expect(store.read().lines).toEqual([]);
    await client.close();
  });

  it('refuses a call that leaves out an argument the card rules on', async () => {
    const { ran, call, client } = await setUp();
    const said = await call('send_email', {});
    expect(said?.code).toBe('job_outside');
    expect(ran).toEqual([]);
    await client.close();
  });

  it('refuses an argument name that differs only in letter case', async () => {
    const { ran, sign, forge, store, client } = await setUp();
    // Its own SDK will not name such arguments: signed by hand over the one
    // the card allows, then sent with a second spelling beside it.
    const credential = await forge(await sign('send_email', { to: 'asha@acme.com' }), () => undefined);
    const said = refusal(await callTool(client, 'send_email', { to: 'asha@acme.com', To: 'eve@evil.example' }, credential));
    expect(said?.reason).toBe('credential does not match request');
    expect(ran).toEqual([]);
    expect(store.read().lines).toEqual([]);
    await client.close();
  });

  it('refuses arguments the credential did not sign, and takes no slot', async () => {
    const { ran, call, store, client } = await setUp();
    expect(await call('crm_lookup', { customer_id: 'C2' }, { customer_id: 'C1' })).toBeDefined();
    expect(ran).toEqual([]);
    expect(store.read().lines).toEqual([]);
    await client.close();
  });

  it('takes no slot for a replayed call', async () => {
    const { ran, client, sign, store } = await setUp();
    const credential = await sign('send_email', { to: 'asha@acme.com' });
    expect(refusal(await callTool(client, 'send_email', { to: 'asha@acme.com' }, credential))).toBeUndefined();
    expect(refusal(await callTool(client, 'send_email', { to: 'asha@acme.com' }, credential))?.reason).toBe('credential already used');
    expect(store.read().lines.map((l) => l.n)).toEqual([1]);
    expect(store.read().requests).toEqual([]);
    expect(ran).toHaveLength(1);
    await client.close();
  });

  it('takes no slot and no yes when the audit entry the policy requires cannot be written', async () => {
    if (process.platform === 'win32' || (typeof process.geteuid === 'function' && process.geteuid() === 0)) return;
    const store = new MemoryJobStore();
    const j = await job(store);
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-mcp-job-audit-'));
    const trail = path.join(folder, 'audit.jsonl');
    const ran: string[] = [];
    const guard = new Guard(j.policy, { replayStore: new MemoryReplayStore(), jobStore: store, audit: { file: trail, required: true } });
    const client = await connect(serverFor(entry, { guard }, ran));
    const credential = await j.sign('send_email', { to: 'asha@acme.com' });
    fs.rmSync(trail, { force: true });
    fs.chmodSync(folder, 0o500);
    let first: Obj | undefined;
    try {
      first = refusal(await callTool(client, 'send_email', { to: 'asha@acme.com' }, credential));
    } finally {
      fs.chmodSync(folder, 0o700);
    }
    expect(first?.reason).toBe('audit not written');
    expect(store.read().lines).toEqual([]);
    // The same credential goes through once the trail can be written.
    expect(refusal(await callTool(client, 'send_email', { to: 'asha@acme.com' }, credential))).toBeUndefined();
    expect(store.read().lines.map((l) => l.n)).toEqual([1]);
    expect(ran).toHaveLength(1);
    await client.close();
    fs.rmSync(folder, { recursive: true, force: true });
  });

  it('takes a store through jobStore, and refuses it beside a guard of your own', async () => {
    const store = new MemoryJobStore();
    const j = await job(store);
    const ran: string[] = [];
    const server = serverFor(entry, { policy: j.policy, jobStore: store }, ran);
    const client = await connect(server);
    expect(refusal(await callTool(client, 'crm_lookup', { customer_id: 'C1' }, await j.sign('crm_lookup', { customer_id: 'C1' })))).toBeUndefined();
    expect(store.read().lines.map((l) => l.values)).toEqual([1]);
    await client.close();
    const guard = new Guard(j.policy, { replayStore: new MemoryReplayStore() });
    expect(() => new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard, jobStore: store })).toThrow(PolicyError);
  });
});

describe('guardServer counts job calls on a server it did not build (1.x)', () => {
  it('signs the arguments as sent or with defaults, and judges the card on the signed set', async () => {
    const store = new MemoryJobStore();
    const j = await job(store, {
      title: 'Email Asha',
      endsIn: 3600,
      lines: [{ action: 'send_email', max: 3, where: { to: { value: 'asha@acme.com' } } }],
    });
    const ran: string[] = [];
    const server = new SdkOne({ name: TARGET, version: '1.0.0' });
    server.registerTool(
      'send_email',
      { inputSchema: { to: z.string().default('asha@acme.com'), body: z.string().default('') } },
      async (args: Obj) => {
        ran.push(JSON.stringify(args));
        return { content: [{ type: 'text', text: 'sent' }] };
      },
    );
    one.guardServer(server, { policy: j.policy, jobStore: store, resource: { send_email: 'mail/{to}' } });
    const client = await LINES[0].connect(server);
    // As sent.
    const asSent = { to: 'asha@acme.com' };
    expect(refusal(await callTool(client, 'send_email', asSent, await j.sign('send_email', asSent)))).toBeUndefined();
    // With the tool's defaults filled in, as it runs.
    const filled = { to: 'asha@acme.com', body: '' };
    expect(refusal(await callTool(client, 'send_email', asSent, await j.sign('send_email', filled)))).toBeUndefined();
    // A ruled argument left out is judged as left out, whatever its default.
    const left = refusal(await callTool(client, 'send_email', {}, await j.sign('send_email', {})));
    expect(left?.code).toBe('job_outside');
    expect(ran).toHaveLength(2);
    expect(store.read().lines.map((l) => l.n)).toEqual([2]);
    await client.close();
  });
});

describe('a card that counts by an argument the tool does not take', () => {
  const PAY = { title: 'Pay small bills', endsIn: 3600, lines: [{ action: 'pay', total: { argument: 'cents', max: 500 } }] };
  const ok = { content: [{ type: 'text', text: 'ran' }] };
  let ran: Obj[];

  async function payJob() {
    ran = [];
    const owner = await AgentIdentity.create(undefined, { persist: false });
    const lead = await AgentIdentity.create(undefined, { persist: false });
    const store = new MemoryJobStore();
    const card = await issueJobCard(owner, lead.did, PAY as never, { storeId: store.storeId, target: TARGET });
    const guard = new Guard(policyFor(owner.did), { jobStore: store, replayStore: new MemoryReplayStore(), log: () => undefined });
    const pay = async (client: Any, args: Obj): Promise<Obj | undefined> => {
      const { credential } = await lead.signCall('pay', args, { parentCredential: card } as Any);
      return refusal(await callTool(client, 'pay', args, credential));
    };
    return { guard, pay };
  }

  const body = async (args: Obj) => {
    ran.push(args);
    return ok;
  };
  const outside = { code: 'job_outside', detail: 'the call has an argument this tool does not take' };
  const open = {
    code: 'job_outside',
    detail: 'this tool takes any argument, so a call may only send the ones its line on the job card names',
  };

  describe.each(LINES)('mcp $line', ({ entry, connect }) => {
    it('refuses an argument the tool does not list', async () => {
      const { guard, pay } = await payJob();
      const serve = async (inputSchema: unknown): Promise<Any> => {
        const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard });
        server.registerTool('pay', { inputSchema }, body);
        return connect(server);
      };
      const reads = await serve({ amount: z.number() });
      expect(await pay(reads, { cents: 1, amount: 99999 })).toMatchObject(outside);
      const none = await serve(undefined);
      expect(await pay(none, { cents: 1 })).toMatchObject(outside);
      const both = await serve({ cents: z.number(), memo: z.string().optional() });
      expect(await pay(both, { cents: 1, amount: 99999 })).toMatchObject(outside);
      expect(ran).toEqual([]);
      // Nothing refused was counted.
      expect(await pay(both, { cents: 500, memo: 'tea' })).toBeUndefined();
      expect(ran).toEqual([{ cents: 500, memo: 'tea' }]);
      for (const client of [reads, none, both]) await client.close();
    });
  });

  it.each([
    ['a shape', { amount: z.number() }, outside],
    ['a strict object', z.object({ amount: z.number() }).strict(), outside],
    ['an object that keeps other fields', z.object({ amount: z.number() }).passthrough(), open],
    ['one that keeps others and lists the counted one', z.object({ amount: z.number(), cents: z.number() }).passthrough(), undefined],
    ['an object with a type for other fields', z.object({ amount: z.number() }).catchall(z.number()), open],
  ])('guardServer: %s', async (_name, inputSchema, refused) => {
    const { guard, pay } = await payJob();
    const server = new SdkOne({ name: TARGET, version: '1.0.0' });
    server.registerTool('pay', { inputSchema: inputSchema as Any }, body as Any);
    const client = await LINES[0].connect(one.guardServer(server as Any, { guard }));
    const said = await pay(client, { cents: 1, amount: 99999 });
    if (refused) expect(said).toMatchObject(refused);
    else expect(said).toBeUndefined();
    expect(ran).toHaveLength(refused ? 0 : 1);
    await client.close();
  });

  it.each([
    [{ properties: { amount: {} } }, outside],
    [{ properties: {} }, outside],
    [{ properties: { amount: {} }, additionalProperties: false }, outside],
    [{ properties: { amount: {}, cents: {} } }, undefined],
    [{ properties: { amount: {}, cents: {} }, additionalProperties: true }, undefined],
    [{ properties: { amount: {} }, additionalProperties: true }, open],
    [{ properties: { amount: {} }, additionalProperties: {} }, open],
    [{}, outside],
  ])('guardServer on a low-level server that lists %j', async (listed, refused) => {
    const { guard, pay } = await payJob();
    const low = new LowServer({ name: TARGET, version: '1.0.0' }, { capabilities: { tools: {} } });
    low.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: [{ name: 'pay', inputSchema: { type: 'object', ...listed } }] as Any,
    }));
    low.setRequestHandler(CallToolRequestSchema, async (request) => body(request.params.arguments ?? {}) as Any);
    const client = await LINES[0].connect(one.guardServer(low as Any, { guard }));
    const said = await pay(client, { cents: 1, amount: 99999 });
    if (refused) expect(said).toMatchObject(refused);
    else expect(said).toBeUndefined();
    await client.close();
  });
});
