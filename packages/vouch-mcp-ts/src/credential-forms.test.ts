/**
 * The `credential` argument of a guarded tool: sent as text or as the JSON
 * object itself, and never confused with an argument of the tool's own. The
 * cases of tests/test_guard_mcp_credential_forms.py, over a real client.
 */

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { McpServer as BaseMcpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { AgentIdentity, Guard, MemoryReplayStore, callResource, policyFromObject } from '@vouch-protocol-official/sdk';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { CREDENTIAL_META_KEY, McpServer, guardServer } from './index.js';

type Args = Record<string, unknown>;
const READ = { path: 'reports/q3' };
const said = (text: string) => ({ content: [{ type: 'text' as const, text }] });

async function caller() {
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const policy = policyFromObject(
    {
      version: 1,
      target: 'files',
      trust: { issuers: [agent.did] },
      checks: { revocation: false },
      rules: [{ did: agent.did, allow: [{ action: '*', resource: '**' }] }],
    },
    { env: {} },
  );
  const guard = new Guard(policy, { replayStore: new MemoryReplayStore() });
  const sign = (action: string, args: Args) => agent.sign({ action, target: 'files', resource: callResource(args) });
  return { guard, sign };
}

async function client(server: { connect(transport: unknown): Promise<void> }): Promise<Client> {
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const c = new Client({ name: 'c', version: '1.0.0' });
  await c.connect(clientSide);
  return c;
}

async function call(c: Client, name: string, args: Args, credential?: unknown) {
  const _meta = credential === undefined ? undefined : { [CREDENTIAL_META_KEY]: credential };
  const r = (await c.callTool({ name, arguments: args, _meta })) as { isError?: boolean; content: Array<{ text: string }> };
  const text = r.content[0].text;
  const refusal = r.isError ? (JSON.parse(text.slice(text.indexOf('{'))) as Args) : undefined;
  return { text, refusal };
}

async function files() {
  const { guard, sign } = await caller();
  const server = new McpServer({ name: 'files', version: '1.0.0' }, { guard });
  const ran: unknown[] = [];
  server.registerTool('read_file', { inputSchema: { path: z.string() } }, async (args: Args) => {
    ran.push(args);
    return said(`contents of ${args.path}`);
  });
  return { c: await client(server), sign, ran };
}

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});

describe('the credential argument', () => {
  it('is taken as text or as the object', async () => {
    const { c, sign, ran } = await files();
    for (const form of [(v: unknown) => JSON.stringify(v), (v: unknown) => v]) {
      const credential = form(await sign('read_file', READ));
      expect((await call(c, 'read_file', { ...READ, credential })).text).toBe('contents of reports/q3');
      expect((await call(c, 'read_file', { ...READ, credential })).refusal?.reason).toBe('credential already used');
    }
    expect(ran).toEqual([READ, READ]);
  });

  it.each([
    [{}, 'no credential', undefined],
    [{ credential: null }, 'no credential', undefined],
    [{ credential: '' }, 'no credential', undefined],
    [{ credential: '{nope' }, 'credential not readable', 'not valid JSON'],
    [{ credential: [] }, 'credential not readable', 'credential must be a JSON object'],
    [{ credential: 7 }, 'credential not readable', 'credential must be a JSON object'],
    [{ credential: false }, 'credential not readable', 'credential must be a JSON object'],
    [{ credential: {} }, 'credential did not verify', 'no issuer'],
  ])('%j is refused as %s', async (sent, reason, detail) => {
    const { c, ran } = await files();
    const { refusal } = await call(c, 'read_file', { ...READ, ...sent });
    expect([refusal?.reason, refusal?.detail]).toEqual([reason, detail]);
    expect(ran).toEqual([]);
  });

  it('stays an optional string in the published schema', async () => {
    const { c } = await files();
    const schema = (await c.listTools()).tools[0].inputSchema as { properties: Record<string, Args>; required?: string[] };
    expect(schema.properties.credential.type).toBe('string');
    expect(schema.properties.credential.description).toMatch(/_meta/);
    expect(schema.required).toEqual(['path']);
  });

  it('loses to _meta, whatever a model made up', async () => {
    const { c, sign, ran } = await files();
    for (const credential of ['please', { token: 'made up' }, 3]) {
      const { refusal } = await call(c, 'read_file', { ...READ, credential }, await sign('read_file', READ));
      expect(refusal).toBeUndefined();
    }
    expect(ran.length).toBe(3);
  });
});

describe("a tool's own credential argument", () => {
  const login = async (args: Args) => said(`${args.user} ${args.credential}`);

  it('is refused when the tool is registered, and allowed on an unprotected tool', async () => {
    const { guard } = await caller();
    const server = new McpServer({ name: 'files', version: '1.0.0' }, { guard });
    const inputSchema = { user: z.string(), credential: z.string() };
    const own = /tool 'login' has a `credential` argument of its own/;
    expect(() => server.registerTool('login', { inputSchema }, login)).toThrow(own);
    expect(() => server.registerTool('login', { inputSchema: z.object(inputSchema) }, login)).toThrow(own);
    expect(() => server.tool('login', inputSchema, login)).toThrow(own);
    // Whatever the other arguments are called.
    for (const other of ['shape', 'properties', 'type']) {
      const fields = { [other]: z.string(), credential: z.string() };
      expect(() => server.registerTool('login', { inputSchema: fields }, login)).toThrow(own);
      expect(() => server.registerTool('login', { inputSchema: z.object(fields) }, login)).toThrow(own);
    }
    server.registerTool('login', { inputSchema, unprotected: true }, login);
    const c = await client(server);
    expect((await call(c, 'login', { user: 'ram', credential: 'pw' })).text).toBe('ram pw');
  });

  function sdkServer() {
    const server = new BaseMcpServer({ name: 'files', version: '1.0.0' });
    const got: unknown[] = [];
    server.registerTool('login', { inputSchema: { user: z.string(), credential: z.any().optional() } }, async (args: Args) => {
      got.push(args.credential);
      return said('in');
    });
    server.registerTool('read_file', { inputSchema: { path: z.string() } }, async (args: Args) => said(String(args.path)));
    return { server, got };
  }

  function lowLevelServer() {
    const server = new Server({ name: 'files', version: '1.0.0' }, { capabilities: { tools: {} } });
    const got: unknown[] = [];
    const tool = (name: string, ...names: string[]) => ({
      name,
      inputSchema: { type: 'object' as const, properties: Object.fromEntries(names.map((n) => [n, { type: 'string' }])) },
    });
    // Listed in pages: the tool in question is on the second one.
    server.setRequestHandler(ListToolsRequestSchema, async (request) =>
      request.params?.cursor === 'two'
        ? { tools: [tool('login', 'user', 'credential')] }
        : { tools: [tool('read_file', 'path')], nextCursor: 'two' },
    );
    server.setRequestHandler(CallToolRequestSchema, async (request) => {
      if (request.params.name === 'login') got.push(request.params.arguments?.credential);
      return said(String(request.params.arguments?.path ?? 'in'));
    });
    return { server, got };
  }

  it.each([
    ['McpServer', sdkServer],
    ['a low-level Server', lowLevelServer],
  ])('is not silently dropped by guardServer on %s', async (_name, build) => {
    const { guard, sign } = await caller();
    const { server, got } = build();
    guardServer(server, { guard });
    const c = await client(server);
    const good = await sign('login', { user: 'ram' });

    const { refusal } = await call(c, 'login', { user: 'ram', credential: 'pw' }, good);
    expect(refusal?.reason).toBe('tool is not protected');
    expect(refusal?.detail).toMatch(/remove the tool's argument or give it another name/);
    expect(got).toEqual([]);

    // Nothing was used up, and a call that does not send the argument runs.
    expect((await call(c, 'login', { user: 'ram', credential: null }, good)).text).toBe('in');
    // Sent only as the argument, it is read as the caller's credential.
    expect((await call(c, 'login', { user: 'ram', credential: 'pw' })).refusal?.reason).toBe('credential not readable');
    const credential = await sign('login', { user: 'ram' });
    expect((await call(c, 'login', { user: 'ram', credential })).text).toBe('in');
    expect(got).toEqual([undefined, undefined]);
    // A tool without one ignores a made-up argument beside _meta.
    const read = await call(c, 'read_file', { ...READ, credential: 'made up' }, await sign('read_file', READ));
    expect(read.text).toBe('reports/q3');
  });
});

describe('a tool whose inputSchema is a Zod object', () => {
  const path = { path: z.string() };
  it.each([
    ['plain', z.object(path)],
    ['strict', z.object(path).strict()],
  ])('is guarded like one given as a plain shape (%s)', async (_name, inputSchema) => {
    const { guard, sign } = await caller();
    const server = new McpServer({ name: 'files', version: '1.0.0' }, { guard });
    server.registerTool('read_file', { inputSchema }, async (args: Args) => said(String(args.path)));
    const c = await client(server);
    const schema = (await c.listTools()).tools[0].inputSchema as { properties: Args };
    expect(Object.keys(schema.properties).sort()).toEqual(['credential', 'path']);
    expect((await call(c, 'read_file', READ, await sign('read_file', READ))).text).toBe('reports/q3');
    expect((await call(c, 'read_file', READ)).refusal?.reason).toBe('no credential');
  });

  it('is refused in plain words when no field can be added to it', async () => {
    const { guard } = await caller();
    const server = new McpServer({ name: 'files', version: '1.0.0' }, { guard });
    expect(() => server.registerTool('t', { inputSchema: z.string() }, async () => said(''))).toThrow(/tool 't': inputSchema must be a Zod object/);
  });
});

describe("tool(), the SDK's older way to register", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  type Register = (server: any, body: (args: Args) => Promise<unknown>) => void;

  async function run(register: Register, args: Args) {
    const { guard, sign } = await caller();
    const server = new McpServer({ name: 'files', version: '1.0.0' }, { guard });
    const ran: Args[] = [];
    register(server, async (got) => {
      ran.push(got);
      return said('ran');
    });
    const c = await client(server);
    const without = await call(c, 'wipe', args);
    const ranWithout = ran.length;
    const signed = await call(c, 'wipe', args, await sign('wipe', args));
    return { c, without, ranWithout, signed, ran };
  }

  it('an argument called unprotected or resource is an argument', async () => {
    const fields = { path: z.string(), unprotected: z.boolean().optional(), resource: z.string().optional() };
    const args = { path: 'a', unprotected: true, resource: 'x' };
    const out = await run((server, body) => server.tool('wipe', fields, body), args);
    expect([out.without.refusal?.reason, out.ranWithout]).toEqual(['no credential', 0]);
    expect(out.signed.refusal).toBeUndefined();
    expect(out.ran).toEqual([args]);
  });

  it("takes the SDK's own forms, annotations included", async () => {
    const hints = { title: 'Wipe', readOnlyHint: false };
    const out = await run((server, body) => server.tool('wipe', 'Wipes.', { path: z.string() }, hints, body), { path: 'a' });
    expect([out.without.refusal?.reason, out.ran]).toEqual(['no credential', [{ path: 'a' }]]);
    const listed = (await out.c.listTools()).tools[0];
    expect([listed.description, listed.annotations]).toEqual(['Wipes.', hints]);
    expect(Object.keys(listed.inputSchema.properties ?? {})).toEqual(['path', 'credential']);
  });

  it('turns the guard off for the value true only', async () => {
    const out = await run(
      (server, body) => server.tool('wipe', { path: z.string(), unprotected: true }, body),
      { path: 'a' },
    );
    expect(out.ranWithout).toBe(1);
    const { guard } = await caller();
    const server = new McpServer({ name: 'files', version: '1.0.0' }, { guard });
    const body = async () => said('ran');
    for (const wrong of ['false', 1, null]) {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const config = { unprotected: wrong } as any;
      expect(() => server.tool('wipe', config, body)).toThrow('unprotected must be true or false');
      expect(() => server.registerTool('wipe', config, body)).toThrow('unprotected must be true or false');
    }
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect(() => server.registerTool('wipe', { resource: 7 } as any, body)).toThrow('resource takes a template');
  });
});
