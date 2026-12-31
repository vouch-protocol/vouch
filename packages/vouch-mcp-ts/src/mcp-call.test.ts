/**
 * `callMcpTool` against real guarded servers, with the MCP SDK's own clients:
 * `@modelcontextprotocol/sdk` 1.x and `@modelcontextprotocol/client` 2.x. On the
 * 2.x line a tool may ask for more input and expect the call again, and each
 * round needs a credential of its own. Mirrors tests/test_agent_call.py.
 */

import { Client as ClientOne } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport as TransportOne } from '@modelcontextprotocol/sdk/inMemory.js';
import { Client as ClientTwo, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { InMemoryTransport as TransportTwo, Server, createMcpHandler } from '@modelcontextprotocol/server';
import { AgentIdentity, CallNotSent, Guard, MemoryReplayStore, Rules, callMcpTool, type VouchCredential } from '@vouch-protocol-official/sdk';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { McpServer as McpServerOne } from './index.js';
import { CREDENTIAL_META_KEY, McpServer as McpServerTwo } from './server.js';

const TARGET = 'crm';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

const text = (result: Any): string => (result?.content ?? []).map((c: Any) => c.text ?? '').join('');
const done = (body: string) => ({ content: [{ type: 'text' as const, text: body }] });

let agent: AgentIdentity;
beforeEach(async () => {
  delete process.env.VOUCH_GRANT;
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  vi.spyOn(console, 'warn').mockImplementation(() => undefined);
  agent = await AgentIdentity.create(undefined, { persist: false });
});

function guard(rules: Rules): { guard: Guard } {
  return { guard: new Guard(rules, { replayStore: new MemoryReplayStore() }) };
}

const allowAll = () =>
  new Rules({ target: TARGET, issuers: [agent.did], checks: { revocation: false } }).allow('*', { resource: '**' });

/** The tools of a guarded server, on either line. */
function withTools(server: Any, ran: unknown[]): Any {
  server.registerTool('read_customer', { inputSchema: { id: z.number() }, resource: 'customers/{id}' }, async ({ id }: Any) => {
    ran.push(id);
    return done(`customer ${id}`);
  });
  server.registerTool('note', { inputSchema: { body: z.string() } }, async ({ body }: Any) => {
    ran.push(body);
    return done(`noted ${body}`);
  });
  server.registerTool(
    'pay',
    { inputSchema: { to: z.string(), cents: z.number() }, resource: 'pay/{to}', amount: 'cents' },
    async ({ to, cents }: Any) => {
      ran.push([to, cents]);
      return done('paid');
    },
  );
  server.registerTool(
    'secret',
    { inputSchema: { id: z.number() }, resource: (args: Any) => `s/${args.id}` },
    async () => done('never'),
  );
  return server;
}

async function lineOne(ran: unknown[], rules: Rules): Promise<Any> {
  const server = withTools(new McpServerOne({ name: TARGET, version: '1.0.0' }, guard(rules)), ran);
  const [here, there] = TransportOne.createLinkedPair();
  await server.connect(there);
  const client = new ClientOne({ name: 'c', version: '1.0.0' });
  await client.connect(here);
  return client;
}

async function lineTwo(ran: unknown[], rules: Rules): Promise<Any> {
  const settings = guard(rules);
  return modern(() => withTools(new McpServerTwo({ name: TARGET, version: '1.0.0' }, settings), ran));
}

async function lineTwoOldServer(ran: unknown[], rules: Rules): Promise<Any> {
  const server = withTools(new McpServerTwo({ name: TARGET, version: '1.0.0' }, guard(rules)), ran);
  const [here, there] = TransportTwo.createLinkedPair();
  await server.connect(there);
  const client = new ClientTwo({ name: 'c', version: '1.0.0' });
  await client.connect(here);
  return client;
}

/** A 2.x client on the 2026-07-28 revision, which answers every question with yes. */
async function modern(make: () => Any, inputRequired: Any = {}): Promise<ClientTwo> {
  const handler = createMcpHandler(make);
  const client = new ClientTwo(
    { name: 'c', version: '1.0.0' },
    { versionNegotiation: { mode: { pin: '2026-07-28' } }, inputRequired, capabilities: { elicitation: { form: {} } } },
  );
  client.setRequestHandler('elicitation/create', async () => ({ action: 'accept', content: {} }));
  const fetch = (url: string | URL | Request, init?: RequestInit) => handler.fetch(new Request(url, init));
  await client.connect(new StreamableHTTPClientTransport(new URL('http://localhost/mcp'), { fetch }));
  return client;
}

describe.each([
  ['1.x', lineOne],
  ['2.x', lineTwo],
  ['2.x, to a server of the 2025 revision', lineTwoOldServer],
])('a guarded server on MCP %s', (_line, connect) => {
  it('runs a call signed for what it publishes', async () => {
    const ran: unknown[] = [];
    const client = await connect(ran, allowAll());
    const call = (tool: string, args: Any) => callMcpTool(agent, client, tool, args, { target: TARGET });
    expect(text(await call('read_customer', { id: 1 }))).toBe('customer 1');
    expect(text(await call('note', { body: 'über' }))).toBe('noted über');
    expect(text(await call('pay', { to: 'acme', cents: 500 }))).toBe('paid');
    expect(ran).toEqual([1, 'über', ['acme', 500]]);
    // The server works this one out with a function, so nobody can know what to sign.
    await expect(call('secret', { id: 1 })).rejects.toThrow(/publishes nothing about what to sign/);
    await client.close();
  });

  it('gives back its refusal, and the tool does not run', async () => {
    const ran: unknown[] = [];
    const rules = new Rules({ target: TARGET, issuers: [agent.did], checks: { revocation: false } }).allow('read_customer', {
      resource: 'customers/1',
    });
    const client = await connect(ran, rules);
    const result: Any = await callMcpTool(agent, client, 'read_customer', { id: 2 }, { target: TARGET });
    expect(result.isError).toBe(true);
    expect(text(result)).toContain('resource outside scope');
    const wrong: Any = await callMcpTool(agent, client, 'read_customer', { id: 1 }, { target: 'bank' });
    expect(text(wrong)).toContain('credential does not match request');
    const stranger = await AgentIdentity.create(undefined, { persist: false });
    expect(text(await callMcpTool(stranger, client, 'read_customer', { id: 1 }, { target: TARGET }))).toContain('untrusted issuer');
    expect(ran).toEqual([]);
    await client.close();
  });

  it('runs a call under a grant from the trusted root, which names the target', async () => {
    const ran: unknown[] = [];
    const boss = await AgentIdentity.create(undefined, { persist: false });
    const rules = new Rules({ target: TARGET, trustedRoot: boss.did, checks: { revocation: false } }).allow('*', { resource: '**' });
    const client = await connect(ran, rules);
    const parentCredential = (await boss.delegate({
      action: 'read_customer', target: TARGET, resource: 'customers', to: agent.did,
    })) as VouchCredential;
    expect(text(await callMcpTool(agent, client, 'read_customer', { id: 1 }, { parentCredential }))).toBe('customer 1');
    expect(text(await callMcpTool(agent, client, 'read_customer', { id: 1 }, { target: TARGET }))).toContain('untrusted issuer');
    expect(ran).toEqual([1]);
    await client.close();
  });
});

// -- a tool that asks for more ---------------------------------------------------------

/** A server with one tool, `t`, that answers each call with the next of `answers`, and notes each credential it gets. */
function roundsServer(answers: string[], got: Any[]): () => Any {
  return () => {
    const server: Any = new Server({ name: TARGET, version: '1.0.0' }, { capabilities: { tools: {} } });
    server.setRequestHandler('tools/list', async () => ({
      tools: [{
        name: 't',
        inputSchema: { type: 'object', properties: { x: { type: 'string' } } },
        _meta: { 'com.vouch-protocol/intent': { arguments: 'all' } },
      }],
    }));
    server.setRequestHandler('tools/call', async (request: Any, ctx: Any) => {
      got.push({ credential: ctx.mcpReq._meta?.[CREDENTIAL_META_KEY], args: request.params.arguments, answers: ctx.mcpReq.inputResponses });
      const step = answers[Math.min(got.length, answers.length) - 1];
      const inputRequests = {
        [`q${got.length}`]: {
          method: 'elicitation/create',
          params: { mode: 'form', message: 'Go on?', requestedSchema: { type: 'object', properties: {} } },
        },
      };
      if (step === 'ask') return { resultType: 'input_required', inputRequests, requestState: `s${got.length}` };
      if (step === 'wait') return { resultType: 'input_required', requestState: `s${got.length}` };
      return done('done');
    });
    return server;
  };
}

async function rounds(answers: string[], inputRequired?: Any): Promise<{ result: Any; got: Any[] }> {
  const got: Any[] = [];
  const client = await modern(roundsServer(answers, got), inputRequired);
  const result = await callMcpTool(agent, client, 't', { x: '1' }, { target: TARGET }).catch((e: unknown) => e);
  await client.close();
  return { result, got };
}

describe('a call in rounds, on MCP 2.x', () => {
  it.each<[string[], number]>([
    [['done'], 1],
    [['wait', 'done'], 2],
    [['ask', 'done'], 2],
    [['ask', 'ask', 'done'], 3],
    [['ask', 'wait', 'done'], 3],
    [['wait', 'ask', 'done'], 3],
  ])('%j takes %d, each with a credential of its own', async (answers, count) => {
    const { result, got } = await rounds(answers);
    expect(text(result)).toBe('done');
    expect(got).toHaveLength(count);
    expect(new Set(got.map((g) => g.credential.id)).size).toBe(count);
    for (const g of got) expect(g.args).toEqual({ x: '1' });
    if (answers[0] === 'ask') expect(got[1].answers).toMatchObject({ q1: { action: 'accept' } });
  });

  it.each<[string[], number, Any]>([
    [['wait'], 2, undefined],
    [['wait', 'wait', 'done'], 2, undefined],
    [['ask', 'wait', 'wait', 'done'], 3, undefined],
    [['ask'], 3, undefined],
    [['ask', 'ask', 'ask', 'done'], 3, undefined],
    [['ask'], 3, { maxRounds: 50 }], // whatever the client allows
  ])('%j gets %d credentials and no more', async (answers, count, inputRequired) => {
    const { result, got } = await rounds(answers, inputRequired);
    expect(result).toBeInstanceOf(CallNotSent);
    expect(result.message).toMatch(/^the next round of t was not sent: the server asked for more rounds than one call may take/);
    expect(got).toHaveLength(count);
    for (const g of got) expect(g.credential).toBeTruthy();
  });

  it("keeps the client's own limit when it is lower, and its choice to answer nothing", async () => {
    const lower = await rounds(['ask'], { maxRounds: 1 });
    expect(lower.result).toBeInstanceOf(Error);
    expect(lower.result).not.toBeInstanceOf(CallNotSent);
    expect(lower.got).toHaveLength(2);
    const none = await rounds(['ask'], { autoFulfill: false });
    expect(none.result).toBeInstanceOf(Error);
    expect(none.got).toHaveLength(1);
  });
});
