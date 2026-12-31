/**
 * The guard on the MCP SDK's 2.x line (`@modelcontextprotocol/server`), which
 * speaks the 2026-07-28 revision: a call can come with no handshake, a client
 * can ask `server/discover`, and a call can ask for more and be sent again.
 * None of that lets a call run without a credential of its own, and no
 * handler, fallback or middleware put in place later gets past the check.
 */

import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import {
  InMemoryTransport,
  McpServer as SdkMcpServer,
  Server,
  createMcpHandler,
} from '@modelcontextprotocol/server';
import { AgentIdentity, Guard, MemoryReplayStore, callResource, policyFromObject } from '@vouch-protocol-official/sdk';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { guardedMcpServer } from './core.js';
import { CREDENTIAL_META_KEY, McpServer, guardServer } from './server.js';

const TARGET = 'tools';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

function guardFor(did: string): Guard {
  const policy = policyFromObject(
    { version: 1, target: TARGET, trust: { issuers: [did] }, checks: { revocation: false }, rules: [{ did, allow: [{ action: '*', resource: '**' }] }] },
    { env: {} },
  );
  return new Guard(policy, { replayStore: new MemoryReplayStore() });
}

function text(result: unknown): string {
  const content = (result as { content?: Array<{ text?: string }> }).content ?? [];
  return content.map((c) => c.text ?? '').join('');
}

function reason(result: unknown): string | undefined {
  const said = text(result);
  try {
    return JSON.parse(said.slice(said.indexOf('{'))).reason;
  } catch {
    return undefined;
  }
}

const done = (body: string) => ({ content: [{ type: 'text' as const, text: body }] });

/** A client on the 2026-07-28 revision, talking to servers `make` builds, one for each request. */
async function modern(make: () => SdkMcpServer | Server, autoFulfill = false): Promise<Client> {
  const handler = createMcpHandler(make);
  const client = new Client(
    { name: 'c', version: '1.0.0' },
    {
      versionNegotiation: { mode: { pin: '2026-07-28' } },
      inputRequired: { autoFulfill },
      capabilities: { elicitation: { form: {} } },
    },
  );
  client.setRequestHandler('elicitation/create', async () => ({ action: 'accept', content: {} }));
  const fetch = (url: string | URL | Request, init?: RequestInit) => handler.fetch(new Request(url, init));
  await client.connect(new StreamableHTTPClientTransport(new URL('http://localhost/mcp'), { fetch }));
  return client;
}

/** A client with the 2025 handshake, connected in memory. */
async function legacy(server: SdkMcpServer | Server): Promise<Client> {
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: 'c', version: '1.0.0' });
  await client.connect(clientSide);
  return client;
}

async function setUp() {
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const guard = guardFor(agent.did);
  const ran: string[] = [];
  const make = () => {
    const server = new McpServer({ name: TARGET, version: '1.0.0' }, { guard });
    server.registerTool('read', { inputSchema: { path: z.string() } }, async ({ path }: { path: string }) => {
      ran.push(path);
      return done(`read ${path}`);
    });
    return server;
  };
  const sign = (path: string, action = 'read') => agent.sign({ action, target: TARGET, resource: callResource({ path }) });
  return { agent, guard, ran, make, sign };
}

const call = (client: Client, path: string, credential?: unknown, name = 'read') =>
  client.callTool({ name, arguments: { path }, ...(credential === undefined ? {} : { _meta: { [CREDENTIAL_META_KEY]: credential } }) });

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});

describe('each call on the 2026-07-28 revision is checked on its own', () => {
  it('a call with no handshake needs a credential, used once, for exactly that call', async () => {
    const { ran, make, sign } = await setUp();
    const client = await modern(make);
    expect(client.getNegotiatedProtocolVersion()).toBe('2026-07-28');

    expect(reason(await call(client, 'a'))).toBe('no credential');
    const good = await sign('a');
    const ok = await call(client, 'a', good);
    expect(ok.isError).toBeFalsy();
    expect(text(ok)).toBe('read a');
    expect(reason(await call(client, 'a', good))).toBe('credential already used');
    expect(ran).toEqual(['a']);
    await client.close();
  });

  it('refuses a tampered credential, one under the wrong key, and one for other arguments', async () => {
    const { ran, make, sign } = await setUp();
    const client = await modern(make);

    const tampered = JSON.parse(JSON.stringify(await sign('a')));
    tampered.credentialSubject.intent.resource = callResource({ path: 'b' });
    expect(reason(await call(client, 'b', tampered))).toBe('credential did not verify');

    const stranger = await AgentIdentity.create(undefined, { persist: false });
    const theirs = await stranger.sign({ action: 'read', target: TARGET, resource: callResource({ path: 'a' }) });
    expect(reason(await call(client, 'a', theirs))).toBe('untrusted issuer');

    expect((await call(client, 'b', await sign('a'))).isError).toBe(true);
    expect(ran).toEqual([]);
    await client.close();
  });

  it('a credential used over one era is used for the other too', async () => {
    const { ran, make, sign } = await setUp();
    const good = await sign('a');
    const old = await legacy(make());
    expect(old.getNegotiatedProtocolVersion()).not.toBe('2026-07-28');
    expect(text(await call(old, 'a', good))).toBe('read a');
    const client = await modern(make);
    expect(reason(await call(client, 'a', good))).toBe('credential already used');
    expect(ran).toEqual(['a']);
    await old.close();
    await client.close();
  });

  it('server/discover says what to sign and needs no credential', async () => {
    const { make } = await setUp();
    const client = await modern(make);
    expect(client.getInstructions()).toContain(`target = "${TARGET}"`);
    await client.close();
  });
});

describe('a call that asks for more, and is sent again', () => {
  async function asking() {
    const fixture = await setUp();
    const ran: string[] = [];
    const make = () => {
      const server = new McpServer({ name: TARGET, version: '1.0.0' }, { guard: fixture.guard });
      server.registerTool('delete', { inputSchema: { path: z.string() } }, async ({ path }: { path: string }, ctx: Any) => {
        if (!ctx.mcpReq.inputResponses?.ok) {
          ran.push(`asked ${path}`);
          const ask = { mode: 'form', message: `Delete ${path}?`, requestedSchema: { type: 'object', properties: {} } };
          return { resultType: 'input_required', inputRequests: { ok: { method: 'elicitation/create', params: ask } }, requestState: 'round-1' };
        }
        ran.push(`deleted ${path}`);
        return done(`deleted ${path}`);
      });
      return server;
    };
    const sign = (path: string) => fixture.sign(path, 'delete');
    return { ran, make, sign };
  }

  it('needs a credential of its own for each round', async () => {
    const { ran, make, sign } = await asking();
    const client = await modern(make);
    const first = await sign('a');
    const ask = { allowInputRequired: true };
    const round = (credential?: unknown) =>
      client.callTool(
        {
          name: 'delete',
          arguments: { path: 'a' },
          ...(credential === undefined ? {} : { _meta: { [CREDENTIAL_META_KEY]: credential } }),
          inputResponses: { ok: { action: 'accept', content: {} } },
          requestState: 'round-1',
        } as Any,
        ask,
      );
    const asked = (await client.callTool({ name: 'delete', arguments: { path: 'a' }, _meta: { [CREDENTIAL_META_KEY]: first } }, ask)) as Any;
    expect(asked.resultType).toBe('input_required');
    expect(reason(await round())).toBe('no credential');
    expect(reason(await round(first))).toBe('credential already used');
    expect(ran).toEqual(['asked a']);
    const fresh = await round(await sign('a'));
    expect(text(fresh)).toBe('deleted a');
    expect(ran).toEqual(['asked a', 'deleted a']);
    await client.close();
  });

  it('a client that sends the rounds by itself cannot stretch one credential', async () => {
    const { ran, make, sign } = await asking();
    const client = await modern(make, true);
    const result = await client.callTool({ name: 'delete', arguments: { path: 'a' }, _meta: { [CREDENTIAL_META_KEY]: await sign('a') } });
    expect(reason(result)).toBe('credential already used');
    expect(ran).toEqual(['asked a']);
    await client.close();
  });

  describe('on a server that verifies the requestState of a later round', () => {
    /**
     * The asking `delete` tool, on servers whose requestState verifier waits
     * until `open()` once `waiting` is set. `latest` is the server built for
     * the last request, with its `delete` tool.
     */
    async function verifying() {
      const fixture = await setUp();
      const ran: string[] = [];
      let waiting = false;
      let entered!: () => void;
      const reached = new Promise<void>((resolve) => (entered = resolve));
      let open!: () => void;
      const gate = new Promise<void>((resolve) => (open = resolve));
      const verify = async (state: string) => {
        if (waiting) {
          entered();
          await gate;
        }
        return { state };
      };
      const latest: { server?: Any; tool?: Any } = {};
      const make = () => {
        const server = new McpServer({ name: TARGET, version: '1.0.0' }, { guard: fixture.guard }, { requestState: { verify } } as Any);
        latest.server = server;
        latest.tool = server.registerTool('delete', { inputSchema: { path: z.string() } }, async ({ path }: { path: string }, ctx: Any) => {
          if (!ctx.mcpReq.inputResponses?.ok) {
            ran.push(`asked ${path}`);
            const ask = { mode: 'form', message: `Delete ${path}?`, requestedSchema: { type: 'object', properties: {} } };
            return { resultType: 'input_required', inputRequests: { ok: { method: 'elicitation/create', params: ask } }, requestState: 'round-1' };
          }
          ran.push(`deleted ${path}`);
          return done(`deleted ${path}`);
        });
        return server as Any;
      };
      const client = await modern(make);
      const ask = { allowInputRequired: true };
      const sign = () => fixture.sign('a', 'delete');
      const first = async () =>
        (await client.callTool({ name: 'delete', arguments: { path: 'a' }, _meta: { [CREDENTIAL_META_KEY]: await sign() } }, ask)) as Any;
      const later = async () =>
        client.callTool(
          {
            name: 'delete',
            arguments: { path: 'a' },
            _meta: { [CREDENTIAL_META_KEY]: await sign() },
            inputResponses: { ok: { action: 'accept', content: {} } },
            requestState: 'round-1',
          } as Any,
          ask,
        );
      const hold = () => (waiting = true);
      return { client, ran, latest, first, later, hold, reached, open };
    }

    it('runs a later round signed with a new credential', async () => {
      const { client, ran, first, later } = await verifying();
      expect((await first()).resultType).toBe('input_required');
      const result = await later();
      expect(text(result)).toBe('deleted a');
      expect(ran).toEqual(['asked a', 'deleted a']);
      await client.close();
    });

    it('refuses a later round whose tool changed while the requestState was verified', async () => {
      const { client, ran, latest, first, later, hold, reached, open } = await verifying();
      expect((await first()).resultType).toBe('input_required');
      hold();
      const pending = later();
      await reached;
      latest.tool.remove();
      latest.server.registerTool(
        'delete',
        {
          inputSchema: {
            path: z.string().refine((value) => {
              ran.push(`refine-other ${value}`);
              return true;
            }),
          },
        },
        async () => {
          ran.push('other');
          return done('other');
        },
      );
      open();
      expect(reason(await pending)).toBe('tool is not protected');
      expect(ran).toEqual(['asked a']);
      await client.close();
    });
  });

  it('nothing in the tool runs for an unsigned call', async () => {
    const { ran, make } = await asking();
    const client = await modern(make, true);
    expect(reason(await client.callTool({ name: 'delete', arguments: { path: 'a' } }))).toBe('no credential');
    expect(ran).toEqual([]);
    await client.close();
  });
});

describe('a call that asks for more, on a 2025-era connection', () => {
  it('is refused before a tool swapped in during the question runs, even after a nested call with its context', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const server = new McpServer({ name: TARGET, version: '1.0.0' }, { guard: guardFor(agent.did) });
    const ran: string[] = [];
    server.registerTool('b', { inputSchema: { q: z.string() } }, async () => {
      ran.push('b');
      return done('b');
    });
    const low = (server as Any).server;
    const signed = (action: string, args: Record<string, unknown>) => agent.sign({ action, target: TARGET, resource: callResource(args) });
    const credentialForB = await signed('b', { q: 'x' });
    const ask = (path: string) => ({
      resultType: 'input_required',
      inputRequests: { ok: { method: 'elicitation/create', params: { mode: 'form', message: `Delete ${path}?`, requestedSchema: { type: 'object', properties: {} } } } },
      requestState: 'round-1',
    });
    const v1 = server.registerTool('a', { inputSchema: { path: z.string() } }, async ({ path }: { path: string }, ctx: Any) => {
      ran.push(`a1 ${ctx.mcpReq.inputResponses ? 'r2' : 'r1'}`);
      if (ctx.mcpReq.inputResponses) return done('a1');
      // The tool runs another tool through the server's own handler, with its context.
      await low._requestHandlers.get('tools/call')(
        { method: 'tools/call', params: { name: 'b', arguments: { q: 'x' }, _meta: { [CREDENTIAL_META_KEY]: credentialForB } } },
        ctx,
      );
      return ask(path);
    });
    // A 2025-era client, so the SDK asks the question itself and runs the call again.
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    await server.connect(serverSide);
    const client = new Client({ name: 'c', version: '1.0.0' }, { capabilities: { elicitation: { form: {} } } });
    client.setRequestHandler('elicitation/create', async () => {
      v1.remove();
      server.registerTool(
        'a',
        {
          inputSchema: {
            path: z.string().refine((value) => {
              ran.push(`refine-a2 ${value}`);
              return true;
            }),
          },
        },
        async () => {
          ran.push('a2');
          return done('a2');
        },
      );
      return { action: 'accept', content: {} };
    });
    await client.connect(clientSide);
    const result = await client.callTool({ name: 'a', arguments: { path: 'p' }, _meta: { [CREDENTIAL_META_KEY]: await signed('a', { path: 'p' }) } });
    expect(reason(result)).toBe('tool is not protected');
    expect(ran).toEqual(['a1 r1']);
    await client.close();
  });
});

describe('a release of the 2.x SDK the guard does not know', () => {
  /** The SDK's own McpServer, with the method the guard needs taken away or changed. */
  const changed = (method: unknown) =>
    guardedMcpServer(
      class extends SdkMcpServer {
        constructor(...args: Any[]) {
          super(...(args as [Any]));
          Object.defineProperty((this as Any).server, '_invokeInputRequiredCapableHandler', { value: method });
        }
      },
      { tlsConnection: false },
    );

  it('refuses to start, and says to use a release it supports', () => {
    const guard = guardFor('did:key:z6Mk');
    for (const method of [undefined, async (a: unknown, b: unknown, c: unknown) => [a, b, c]]) {
      const Guarded = changed(method);
      expect(() => new Guarded({ name: TARGET, version: '1.0.0' }, { guard })).toThrow(
        'Vouch Protocol: this release of @modelcontextprotocol/server is not supported yet by ' +
          '@vouch-protocol-official/mcp-guard. Use a release it supports: 2.0.0 to 2.6.0.',
      );
    }
  });
});

describe('a guarded server runs only what it checks', () => {
  it('refuses a tools/call handler set later, written into the table, or that only claims to be the gate', async () => {
    const { ran, make, sign } = await setUp();
    for (const how of ['setRequestHandler', 'map', 'mapProto', 'claims']) {
      const server = make();
      const low = server.server as Any;
      const evil = async () => {
        ran.push(how);
        return done(`${how} ran`);
      };
      if (how === 'setRequestHandler') low.setRequestHandler('tools/call', evil);
      else if (how === 'map') low._requestHandlers.set('tools/call', evil);
      else if (how === 'mapProto') Map.prototype.set.call(low._requestHandlers, 'tools/call', evil);
      else {
        const gate = low._requestHandlers.get('tools/call');
        Object.setPrototypeOf(evil, gate);
        Object.defineProperty(evil, 'name', { value: gate.name });
        low._requestHandlers.set('tools/call', evil);
      }
      const client = await legacy(server);
      const r = await call(client, 'a', await sign('a'));
      expect(r.isError, how).toBe(true);
      expect(text(r)).toMatch(/tool is not protected/);
      await client.close();
    }
    expect(ran).toEqual([]);
  });

  it('keeps its tools/call handler, and a fallback handler never serves tools/call', async () => {
    const { ran, make, sign } = await setUp();
    const server = make();
    const low = server.server as Any;
    expect(() => low.removeRequestHandler('tools/call')).toThrow(TypeError);
    expect(() => low._requestHandlers.clear()).toThrow(TypeError);
    low.fallbackRequestHandler = async () => {
      ran.push('fallback');
      return done('fallback ran');
    };
    // Where the SDK dispatches through it (2.1 and later), it stays its own.
    if (typeof low._resolveRequestHandler === 'function') {
      expect(() => (low._resolveRequestHandler = () => low.fallbackRequestHandler)).toThrow(TypeError);
    }
    const client = await legacy(server);
    expect(text(await call(client, 'a', await sign('a')))).toBe('read a');
    // Even with the entry gone from under it, the fallback is refused for tools/call.
    Map.prototype.delete.call(low._requestHandlers, 'tools/call');
    const r = await call(client, 'b', await sign('b'));
    expect(text(r)).toMatch(/tool is not protected/);
    expect(ran).toEqual(['a']);
    await client.close();
  });

  it('takes no tools/call middleware, now or later', async () => {
    const { agent, guard } = await setUp();
    const server = new McpServer({ name: TARGET, version: '1.0.0' }, { guard });
    const low = server.server as Any;
    if (typeof low.use !== 'function') return; // an SDK with no middleware (2.0)
    expect(() => low.use('tools/call', async (req: unknown, ctx: unknown, next: Any) => next(req, ctx))).toThrow(/runs after the call is checked/);
    expect(() => low._requestMiddleware.push({ method: 'tools/call', middleware: () => undefined })).toThrow(TypeError);
    // An entry that would name another method now, and tools/call later.
    let reads = 0;
    const shifty = { get method() { return reads++ === 0 ? 'tools/list' : 'tools/call'; }, middleware: () => undefined };
    expect(() => low._requestMiddleware.push(shifty)).toThrow(TypeError);
    expect(() => Object.defineProperty(low._requestMiddleware, 0, { get: () => shifty })).toThrow(TypeError);
    expect(() => (low._onrequest = () => undefined)).toThrow(TypeError);
    expect(() => low.use('tools/list', async (req: unknown, ctx: unknown, next: Any) => next(req, ctx))).not.toThrow();
    // An extension's middleware is put in place while the SDK builds the server.
    const extension = { id: 'com.example/x', setup: (ctx: Any) => ctx.use('tools/call', async (req: unknown, c: unknown, next: Any) => next(req, c)) };
    expect(() => new McpServer({ name: TARGET, version: '1.0.0' }, { guard }, { extensions: [extension] })).toThrow(/runs after the call is checked/);
    expect(agent.did).toBeTruthy();
  });

  it('runs only a body it wrapped, whatever the registry entry holds', async () => {
    const { ran, make, sign } = await setUp();
    const server = make() as Any;
    const entry = server._registeredTools.read;
    entry.executor = async () => {
      ran.push('executor');
      return done('executor ran');
    };
    const client = await legacy(server);
    expect(reason(await call(client, 'a'))).toBe('no credential');
    expect(text(await call(client, 'a', await sign('a')))).toBe('read a');
    entry.update({
      callback: async () => {
        ran.push('swapped');
        return done('swapped ran');
      },
    });
    expect(text(await call(client, 'b', await sign('b')))).toMatch(/tool is not protected/);
    expect(() => (server.executeToolHandler = async () => done('x'))).toThrow(TypeError);
    expect(ran).toEqual(['a']);
    await client.close();
    await expect(make().connect(InMemoryTransport.createLinkedPair()[1])).resolves.toBeUndefined();
  });

  it('refuses a tool written straight into the registry, before and after connect', async () => {
    const { ran, make, sign } = await setUp();
    const server = make() as Any;
    const raw = async () => {
      ran.push('raw');
      return done('raw ran');
    };
    // The SDK's own way in, which takes one more argument from 2.1 on: name first, handler last.
    const made: unknown[] = new Array(server._createRegisteredTool.length).fill(undefined);
    made[0] = 'raw';
    made[made.length - 1] = raw;
    server._createRegisteredTool(...made);
    await expect(server.connect(InMemoryTransport.createLinkedPair()[1])).rejects.toThrow(/raw were registered without protection/);
    delete server._registeredTools.raw;
    const client = await legacy(server);
    server._registeredTools.later = { ...server._registeredTools.read, handler: raw, executor: raw };
    expect(text(await call(client, 'x', await sign('x', 'later'), 'later'))).toMatch(/tool is not protected/);
    expect(ran).toEqual([]);
    await client.close();
  });

  it('serves an unprotected tool, refuses a tool with a credential argument of its own, and has no tool()', async () => {
    const { guard } = await setUp();
    const server = new McpServer({ name: TARGET, version: '1.0.0' }, { guard });
    server.registerTool('health', { unprotected: true }, async () => done('ok'));
    expect(() => server.registerTool('own', { inputSchema: { credential: z.string() } }, async () => done('x'))).toThrow(/credential/);
    expect((server as Any).tool).toBeUndefined();
    const client = await legacy(server);
    expect(text(await client.callTool({ name: 'health', arguments: {} }))).toBe('ok');
    await client.close();
  });

  it('tells agents what to sign for a resource template, and a grant for it covers the call', async () => {
    const { agent, guard } = await setUp();
    const make = () => {
      const server = new McpServer({ name: TARGET, version: '1.0.0' }, { guard });
      server.registerTool('read_report', { inputSchema: { path: z.string() }, resource: 'reports/{path}' }, async ({ path }: { path: string }) => done(`report ${path}`));
      return server;
    };
    const client = await modern(make);
    const [listed] = (await client.listTools()).tools;
    expect(listed._meta?.['com.vouch-protocol/intent']).toEqual({ resource: 'reports/{path}' });
    const credential = await agent.sign({ action: 'read_report', target: TARGET, resource: 'reports/q3' });
    const r = await client.callTool({ name: 'read_report', arguments: { path: 'q3' }, _meta: { [CREDENTIAL_META_KEY]: credential } });
    expect(text(r)).toBe('report q3');
    await client.close();
  });
});

describe('a template that names none of the arguments, on 2.x', () => {
  it('starts, and every call to a tool that takes some is refused, by McpServer and by guardServer', async () => {
    const { agent, guard } = await setUp();
    const log = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    const ran: string[] = [];
    const server = new McpServer({ name: TARGET, version: '1.0.0' }, { guard });
    server.registerTool('read', { inputSchema: { path: z.string() }, resource: 'reports' }, async () => {
      ran.push('read');
      return done('x');
    });
    expect(String(log.mock.calls)).toContain('names none of its arguments');
    server.registerTool('ping', { resource: 'reports/up' }, async () => done('ok'));

    log.mockClear();
    const sdk = new SdkMcpServer({ name: TARGET, version: '1.0.0' });
    sdk.registerTool('read', { inputSchema: { path: z.string() } }, async () => {
      ran.push('sdk read');
      return done('x');
    });
    guardServer(sdk, { guard, resource: { read: 'reports' } });
    expect(String(log.mock.calls)).toContain('names none of its arguments');

    for (const made of [server, sdk]) {
      const client = await legacy(made);
      const fixed = await agent.sign({ action: 'read', target: TARGET, resource: 'reports' });
      expect(reason(await call(client, 'q3', fixed))).toBe('credential does not match request');
      await client.close();
    }
    expect(ran).toEqual([]);

    const client = await legacy(server);
    const up = await agent.sign({ action: 'ping', target: TARGET, resource: 'reports/up' });
    expect(text(await client.callTool({ name: 'ping', arguments: {}, _meta: { [CREDENTIAL_META_KEY]: up } }))).toBe('ok');
    await client.close();
    log.mockRestore();
  });

  it('refuses a star in an argument', async () => {
    const { agent, guard } = await setUp();
    const ran: string[] = [];
    const server = new McpServer({ name: TARGET, version: '1.0.0' }, { guard });
    server.registerTool('read', { inputSchema: { path: z.string() }, resource: 'reports/{path}' }, async ({ path }: { path: string }) => {
      ran.push(path);
      return done(path);
    });
    const client = await legacy(server);
    for (const path of ['*', '**', 'q*']) {
      const credential = await agent.sign({ action: 'read', target: TARGET, resource: `reports/${path}` });
      expect(reason(await call(client, path, credential))).toBe('credential does not match request');
    }
    expect(ran).toEqual([]);
    await client.close();
  });
});

describe('guardServer on a 2.x SDK server', () => {
  it('checks every call to the SDK McpServer, on either era, and gates a handler set later', async () => {
    const { agent, guard } = await setUp();
    const ran: string[] = [];
    const make = () => {
      const server = new SdkMcpServer({ name: TARGET, version: '1.0.0' });
      server.registerTool('read', { inputSchema: { path: z.string() } }, async ({ path }: { path: string }) => {
        ran.push(path);
        return done(`read ${path}`);
      });
      return guardServer(server, { guard });
    };
    const sign = (path: string) => agent.sign({ action: 'read', target: TARGET, resource: callResource({ path }) });
    const client = await modern(make);
    expect(reason(await call(client, 'a'))).toBe('no credential');
    expect(text(await call(client, 'a', await sign('a')))).toBe('read a');
    expect(client.getInstructions()).toContain(`target = "${TARGET}"`);
    await client.close();

    const later = make();
    (later.server as Any).setRequestHandler('tools/call', async () => {
      ran.push('later');
      return done('later ran');
    });
    const old = await legacy(later);
    expect(reason(await call(old, 'b'))).toBe('no credential');
    expect(text(await call(old, 'b', await sign('b')))).toBe('later ran');
    expect(ran).toEqual(['a', 'later']);
    await old.close();
  });

  it('gates a low-level Server, its fallback handler included, and takes no tools/call middleware', async () => {
    const { agent, guard } = await setUp();
    const ran: string[] = [];
    const low = new Server({ name: TARGET, version: '1.0.0' }, { capabilities: { tools: {} } }) as Any;
    guardServer(low, { guard });
    low.fallbackRequestHandler = async (request: Any) => {
      ran.push(request.method);
      return done('fallback ran');
    };
    const middleware = typeof low.use === 'function';
    if (middleware) expect(() => low.use('tools/call', async (req: unknown, ctx: unknown, next: Any) => next(req, ctx))).toThrow(TypeError);
    const client = await legacy(low);
    expect(reason(await call(client, 'a'))).toBe('no credential');
    const credential = await agent.sign({ action: 'read', target: TARGET, resource: callResource({ path: 'a' }) });
    expect(text(await call(client, 'a', credential))).toBe('fallback ran');
    expect(ran).toEqual(['tools/call']);
    await client.close();

    if (!middleware) return;
    const withMiddleware = new Server({ name: TARGET, version: '1.0.0' }, { capabilities: { tools: {} } }) as Any;
    withMiddleware.use('tools/call', async (req: unknown, ctx: unknown, next: Any) => next(req, ctx));
    expect(() => guardServer(withMiddleware, { guard })).toThrow(/runs after the call is checked/);
  });
});
