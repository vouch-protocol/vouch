/**
 * A call refused for having no rule: when the caller sees the tool in the
 * server's tool list, the help says the tool exists and the policy does not
 * allow this identity to use it. A tool the list does not show (a hidden one,
 * or none by that name) keeps the general help, so the refusal says no more
 * than the list does. The reason, detail and code never change, and the
 * owner's log says which policy file and action to change.
 */

import { Client as ClientOne } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport as MemoryOne } from '@modelcontextprotocol/sdk/inMemory.js';
import { Server as LowOne } from '@modelcontextprotocol/sdk/server/index.js';
import { McpServer as SdkOne } from '@modelcontextprotocol/sdk/server/mcp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { Client as ClientTwo } from '@modelcontextprotocol/client';
import { InMemoryTransport as MemoryTwo, McpServer as SdkTwo, Server as LowTwo } from '@modelcontextprotocol/server';
import { AgentIdentity, Guard, MemoryReplayStore, helpFor, policyFromObject } from '@vouch-protocol-official/sdk';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { setListTimeoutForTests } from './core.js';
import * as one from './index.js';
import * as two from './server.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

const TARGET = 'files';
const LISTED = helpFor('no matching rule', undefined, 'tool_listed');
const GENERAL = helpFor('no matching rule');
let logged: string[] = [];

beforeEach(() => {
  logged = [];
  vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => void logged.push(args.map(String).join(' ')));
});

function guardFor(did: string): Guard {
  // This identity may read, and nothing else.
  const policy = policyFromObject(
    { version: 1, target: TARGET, trust: { issuers: [did] }, checks: { revocation: false }, rules: [{ did, allow: [{ action: 'read', resource: '**' }] }] },
    { env: {} },
  );
  return new Guard(policy, { replayStore: new MemoryReplayStore() });
}

function body(result: unknown): Record<string, unknown> {
  const said = ((result as { content?: Array<{ text?: string }> }).content ?? []).map((c) => c.text ?? '').join('');
  try {
    return JSON.parse(said.slice(said.indexOf('{'))) as Record<string, unknown>;
  } catch {
    return { text: said };
  }
}

const LINES = [
  {
    line: '1.x',
    entry: one as Any,
    Sdk: SdkOne as Any,
    Low: LowOne as Any,
    handle: (low: Any, method: string, handler: Any) =>
      low.setRequestHandler(method === 'tools/list' ? ListToolsRequestSchema : CallToolRequestSchema, handler),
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
    Sdk: SdkTwo as Any,
    Low: LowTwo as Any,
    handle: (low: Any, method: string, handler: Any) => low.setRequestHandler(method, handler),
    connect: async (server: Any) => {
      const [clientSide, serverSide] = MemoryTwo.createLinkedPair();
      await server.connect(serverSide);
      const client = new ClientTwo({ name: 'c', version: '1.0.0' });
      await client.connect(clientSide);
      return client as Any;
    },
  },
];

describe.each(LINES)('on the $line line', ({ entry, Sdk, Low, handle, connect }) => {
  const done = async () => ({ content: [{ type: 'text' as const, text: 'ran' }] });

  for (const how of ['McpServer', 'guardServer on an SDK server'] as const) {
    it(`${how}: a listed tool, a hidden tool and an allowed tool`, async () => {
      const agent = await AgentIdentity.create(undefined, { persist: false });
      const guard = guardFor(agent.did);
      let server: Any;
      if (how === 'McpServer') {
        server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard });
      } else {
        server = new Sdk({ name: TARGET, version: '1.0.0' });
      }
      const shape = { inputSchema: { path: z.string() } };
      server.registerTool('read', shape, done);
      server.registerTool('delete', shape, done);
      const hidden = server.registerTool('wipe', shape, done);
      hidden.disable();
      if (how !== 'McpServer') entry.guardServer(server, { guard });
      const client = await connect(server);
      const names = ((await client.listTools()).tools as Array<{ name: string }>).map((t) => t.name);
      expect(names).toEqual(expect.arrayContaining(['read', 'delete']));
      expect(names).not.toContain('wipe');

      const call = async (name: string) => {
        const credential = await agent.sign({ intent: { action: name, target: TARGET, resource: '{"path":"a"}' } });
        return body(await client.callTool({ name, arguments: { path: 'a' }, _meta: { [entry.CREDENTIAL_META_KEY]: credential } }));
      };
      // Allowed, as before.
      expect((await call('read')).text).toBe('ran');
      // Listed, and not allowed: the help says the tool exists.
      const listed = await call('delete');
      expect(listed).toEqual({ error: 'refused', reason: 'no matching rule', tool: 'delete', help: LISTED });
      expect(logged.some((line) => line.includes('"delete"') && line.includes('given in code'))).toBe(true);
      // Hidden from the list: the general help, the same as for no such tool.
      const quiet = await call('wipe');
      expect(quiet.reason).toBe('no matching rule');
      expect(quiet.help).toBe(GENERAL);
      expect(logged.some((line) => line.includes('"wipe"') && line.includes('listed tool'))).toBe(false);
    });
  }

  it('guardServer on a low-level server: no such tool, and a tool its list hides', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const guard = guardFor(agent.did);
    const low = new Low({ name: TARGET, version: '1.0.0' }, { capabilities: { tools: {} } });
    const tool = (name: string) => ({ name, inputSchema: { type: 'object', properties: { path: { type: 'string' } } } });
    handle(low, 'tools/list', async () => ({ tools: [tool('read'), tool('delete')] }));
    handle(low, 'tools/call', async () => ({ content: [{ type: 'text', text: 'ran' }] }));
    entry.guardServer(low, { guard });
    const client = await connect(low);
    const call = async (name: string) => {
      const credential = await agent.sign({ intent: { action: name, target: TARGET, resource: '{"path":"a"}' } });
      return body(await client.callTool({ name, arguments: { path: 'a' }, _meta: { [entry.CREDENTIAL_META_KEY]: credential } }));
    };
    expect((await call('read')).text).toBe('ran');
    expect(await call('delete')).toEqual({ error: 'refused', reason: 'no matching rule', tool: 'delete', help: LISTED });
    // Served by the call handler, but not in the list: general help.
    expect((await call('secret')).help).toBe(GENERAL);
    // No such tool anywhere: the same answer.
    expect(await call('nothing_here')).toEqual({ error: 'refused', reason: 'no matching rule', tool: 'nothing_here', help: GENERAL });
  });

  /** A low-level server whose tool list is `list`, guarded, with a client. */
  async function lowWith(list: (params: Any) => Promise<Any>) {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const low = new Low({ name: TARGET, version: '1.0.0' }, { capabilities: { tools: {} } });
    handle(low, 'tools/list', async (request: Any) => list(request?.params ?? request));
    handle(low, 'tools/call', async () => ({ content: [{ type: 'text', text: 'ran' }] }));
    entry.guardServer(low, { guard: guardFor(agent.did) });
    const client = await connect(low);
    const call = async (name: string) => {
      const credential = await agent.sign({ intent: { action: name, target: TARGET, resource: '{"path":"a"}' } });
      return body(await client.callTool({ name, arguments: { path: 'a' }, _meta: { [entry.CREDENTIAL_META_KEY]: credential } }));
    };
    return { call };
  }
  const tool = (name: string) => ({ name, inputSchema: { type: 'object', properties: { path: { type: 'string' } } } });

  it('refusals in a row ask the tool list once', async () => {
    let asked = 0;
    const { call } = await lowWith(async () => {
      asked += 1;
      return { tools: [tool('read'), tool('delete')] };
    });
    for (let i = 0; i < 5; i++) {
      expect((await call('delete')).help).toBe(LISTED);
      expect((await call('nothing_here')).help).toBe(GENERAL);
    }
    expect(asked).toBe(1);
  });

  it('another identity on the same connection asks the list again', async () => {
    let asked = 0;
    const first = await AgentIdentity.create(undefined, { persist: false });
    const second = await AgentIdentity.create(undefined, { persist: false });
    const policy = policyFromObject(
      {
        version: 1,
        target: TARGET,
        trust: { issuers: [first.did, second.did] },
        checks: { revocation: false },
        rules: [{ did: '*', allow: [{ action: 'read', resource: '**' }] }],
      },
      { env: {} },
    );
    const low = new Low({ name: TARGET, version: '1.0.0' }, { capabilities: { tools: {} } });
    handle(low, 'tools/list', async () => {
      asked += 1;
      return { tools: [tool('read'), tool('delete')] };
    });
    handle(low, 'tools/call', async () => ({ content: [{ type: 'text', text: 'ran' }] }));
    entry.guardServer(low, { guard: new Guard(policy, { replayStore: new MemoryReplayStore() }) });
    const client = await connect(low);
    const call = async (agent: Any, name: string) => {
      const credential = await agent.sign({ intent: { action: name, target: TARGET, resource: '{"path":"a"}' } });
      return body(await client.callTool({ name, arguments: { path: 'a' }, _meta: { [entry.CREDENTIAL_META_KEY]: credential } }));
    };
    expect((await call(first, 'delete')).help).toBe(LISTED);
    expect((await call(first, 'delete')).help).toBe(LISTED);
    const before = asked;
    expect((await call(second, 'delete')).help).toBe(LISTED);
    expect(asked).toBe(before + 1);
  });

  it('a tool list that fails, hangs, or names the tool past the pages read keeps the general help', async () => {
    setListTimeoutForTests(100);
    try {
      const failing = await lowWith(async () => {
        throw new Error('the list is down');
      });
      expect((await failing.call('delete')).help).toBe(GENERAL);
      const hanging = await lowWith(() => new Promise(() => undefined));
      expect((await hanging.call('delete')).help).toBe(GENERAL);
      const long = await lowWith(async (params: Any) => {
        const page = Number(params?.cursor ?? 0);
        return page < 9 ? { tools: [tool(`t${page}`)], nextCursor: String(page + 1) } : { tools: [tool('delete')] };
      });
      expect((await long.call('delete')).help).toBe(GENERAL);
      expect((await long.call('t0')).help).toBe(LISTED);
    } finally {
      setListTimeoutForTests(2000);
    }
  });
});
