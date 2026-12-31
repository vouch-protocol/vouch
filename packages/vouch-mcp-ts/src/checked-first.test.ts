/**
 * A call is checked before any code of the tool's runs, on both lines of the
 * MCP SDK: a refine or a transform in the tool's input schema runs only for a
 * call that passed the check, and the guard reads a default worked out by a
 * function when the tool is registered, never for a call. And the way the server finds
 * the handler for a call cannot be changed by writing properties on its
 * handler table.
 */

import { Client as ClientOne } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport as MemoryOne } from '@modelcontextprotocol/sdk/inMemory.js';
import { Server as LowOne } from '@modelcontextprotocol/sdk/server/index.js';
import { McpServer as SdkOne } from '@modelcontextprotocol/sdk/server/mcp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { Client as ClientTwo } from '@modelcontextprotocol/client';
import { InMemoryTransport as MemoryTwo, McpServer as SdkTwo, Server as LowTwo } from '@modelcontextprotocol/server';
import { AgentIdentity, Guard, MemoryReplayStore, callResource, policyFromObject } from '@vouch-protocol-official/sdk';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import * as one from './index.js';
import { installLine, missingSdk } from './sdk-missing.js';
import * as two from './server.js';

const TARGET = 'shop';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

function guardFor(did: string, replayStore: unknown = new MemoryReplayStore()): Guard {
  const policy = policyFromObject(
    { version: 1, target: TARGET, trust: { issuers: [did] }, checks: { revocation: false }, rules: [{ did, allow: [{ action: '*', resource: '**' }] }] },
    { env: {} },
  );
  return new Guard(policy, { replayStore: replayStore as MemoryReplayStore });
}

/** A replay store that waits for the test to let it go on, as a store across the network can. */
class SlowStore {
  readonly inner = new MemoryReplayStore();
  entered!: () => void;
  readonly reached = new Promise<void>((resolve) => (this.entered = resolve));
  open!: () => void;
  readonly gate = new Promise<void>((resolve) => (this.open = resolve));
  async checkAndMark(key: string, exp: number, now?: number): Promise<boolean> {
    this.entered();
    await this.gate;
    return this.inner.checkAndMark(key, exp, now);
  }
}

const done = (body: string) => ({ content: [{ type: 'text' as const, text: body }] });

function reason(result: unknown): string | undefined {
  const said = ((result as { content?: Array<{ text?: string }> }).content ?? []).map((c) => c.text ?? '').join('');
  try {
    return JSON.parse(said.slice(said.indexOf('{'))).reason;
  } catch {
    return undefined;
  }
}

/** Whether this release of the 2.x line runs extensions (older ones have no `extensions` option). */
const TAKES_EXTENSIONS = (() => {
  let ran = false;
  new SdkTwo({ name: 'probe', version: '1.0.0' }, { extensions: [{ id: 'com.example/probe', setup: () => void (ran = true) }] } as Any);
  return ran;
})();

const LINES = [
  {
    line: '1.x',
    entry: one as Any,
    Sdk: SdkOne as Any,
    Low: LowOne as Any,
    handle: (low: Any, method: string, handler: Any) =>
      low.setRequestHandler(method === 'tools/list' ? ListToolsRequestSchema : CallToolRequestSchema, handler),
    other: two as Any,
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
    other: one as Any,
    connect: async (server: Any) => {
      const [clientSide, serverSide] = MemoryTwo.createLinkedPair();
      await server.connect(serverSide);
      const client = new ClientTwo({ name: 'c', version: '1.0.0' });
      await client.connect(clientSide);
      return client as Any;
    },
  },
];

describe.each(LINES)('on the $line line', ({ line, entry, Sdk, Low, handle, other, connect }) => {
  /** A shop whose tool's input schema runs code of its own, guarded `how`. */
  async function shop(how: 'McpServer' | 'guardServer') {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const guard = guardFor(agent.did);
    const ran: string[] = [];
    const inputSchema = {
      item: z.string().refine((value) => {
        ran.push('refine');
        return value.length > 0;
      }),
      size: z.string().transform((value) => {
        ran.push('transform');
        return value.toUpperCase();
      }),
    };
    const body = async ({ item, size }: { item: string; size: string }) => {
      ran.push('tool');
      return done(`placed ${item} ${size}`);
    };
    let server: Any;
    if (how === 'McpServer') {
      server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard });
      server.registerTool('place', { inputSchema }, body);
    } else {
      server = new Sdk({ name: TARGET, version: '1.0.0' });
      server.registerTool('place', { inputSchema }, body);
      entry.guardServer(server, { guard });
    }
    const client = await connect(server);
    const sign = (args: Record<string, unknown>) => agent.sign({ action: 'place', target: TARGET, resource: callResource(args) });
    const call = async (args: Record<string, unknown>, credential?: unknown) =>
      client.callTool({ name: 'place', arguments: args, ...(credential ? { _meta: { [entry.CREDENTIAL_META_KEY]: credential } } : {}) });
    return { ran, sign, call };
  }

  const ORDER = { item: 'pen', size: 'm' };
  const EVERYTHING = ['refine', 'tool', 'transform'];

  describe.each(['McpServer', 'guardServer'] as const)('through %s', (how) => {
    it('runs no code of the tool for an unsigned call', async () => {
      const { ran, call } = await shop(how);
      expect(reason(await call(ORDER))).toBe('no credential');
      expect(ran).toEqual([]);
    });

    it('runs no code of the tool for a changed call', async () => {
      const { ran, sign, call } = await shop(how);
      expect(reason(await call(ORDER, await sign({ item: 'car', size: 'm' })))).toBe('credential does not match request');
      expect(ran).toEqual([]);
    });

    it('runs no code of the tool for a replayed call', async () => {
      const { ran, sign, call } = await shop(how);
      const credential = await sign(ORDER);
      expect(reason(await call(ORDER, credential))).toBeUndefined();
      expect([...ran].sort()).toEqual(EVERYTHING);
      ran.length = 0;
      expect(reason(await call(ORDER, credential))).toBe('credential already used');
      expect(ran).toEqual([]);
    });

    it('runs all of it, once, for a signed call', async () => {
      const { ran, sign, call } = await shop(how);
      const result = await call(ORDER, await sign(ORDER));
      expect(reason(result)).toBeUndefined();
      expect(JSON.stringify(result)).toContain('placed pen M');
      expect([...ran].sort()).toEqual(EVERYTHING);
    });
  });

  it('refuses a tool renamed after the server started before any code of the tool runs', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard: guardFor(agent.did) });
    const ran: string[] = [];
    const inputSchema = {
      path: z.string().refine((value) => {
        ran.push(`refine ${value}`);
        return true;
      }),
    };
    const handle = server.registerTool('read_file', { inputSchema }, async () => {
      ran.push('tool');
      return done('read');
    });
    const client = await connect(server);
    handle.update({ name: 'open_file' });
    const args = { path: 'q.txt' };
    const call = async (credential?: unknown) =>
      client.callTool({ name: 'open_file', arguments: args, ...(credential ? { _meta: { [entry.CREDENTIAL_META_KEY]: credential } } : {}) });
    expect(reason(await call())).toBe('tool is not protected');
    for (const action of ['open_file', 'read_file']) {
      const credential = await agent.sign({ action, target: TARGET, resource: callResource(args) });
      expect(reason(await call(credential))).toBe('tool is not protected');
    }
    expect(ran).toEqual([]);
  });

  describe('a tool renamed onto a name that had a check', () => {
    /** Guarded `alpha` and `beta`, each with a refine that records what it ran. */
    async function pair() {
      const agent = await AgentIdentity.create(undefined, { persist: false });
      const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard: guardFor(agent.did) });
      const ran: string[] = [];
      const register = (tag: string) =>
        server.registerTool(
          tag,
          {
            inputSchema: {
              path: z.string().refine((value) => {
                ran.push(`refine-${tag} ${value}`);
                return true;
              }),
            },
          },
          async () => {
            ran.push(tag);
            return done(tag);
          },
        );
      const alpha = register('alpha');
      const beta = register('beta');
      const client = await connect(server);
      const args = { path: 'q' };
      const call = async (name: string, credential?: unknown) =>
        reason(await client.callTool({ name, arguments: args, ...(credential ? { _meta: { [entry.CREDENTIAL_META_KEY]: credential } } : {}) }));
      const sign = (action: string) => agent.sign({ action, target: TARGET, resource: callResource(args) });
      return { alpha, beta, ran, call, sign };
    }

    it('is refused before any code of the tool runs when the name is another live guarded tool', async () => {
      const { alpha, ran, call, sign } = await pair();
      alpha.update({ name: 'beta' });
      expect(await call('beta')).toBe('tool is not protected');
      expect(await call('beta', await sign('beta'))).toBe('tool is not protected');
      expect(ran).toEqual([]);
    });

    it('is refused before any code of the tool runs when the name was a removed guarded tool', async () => {
      const { alpha, beta, ran, call, sign } = await pair();
      alpha.remove();
      beta.update({ name: 'alpha' });
      expect(await call('alpha')).toBe('tool is not protected');
      expect(await call('alpha', await sign('alpha'))).toBe('tool is not protected');
      expect(ran).toEqual([]);
    });
  });

  describe('a tool moved back onto its first name', () => {
    // mcp 1.x keeps a tool's first name in update(), so there only a write to
    // the registry moves it back. mcp 2.x moves it back with update({ name }) too.
    const ROUTES = line === '2.x' ? ['update({ name })', 'a write to the registry'] : ['a write to the registry'];

    /**
     * Guarded `read_file` v1, which reads secret/{path}, moved away to
     * `read_file_v1`. `back()` moves it back the way `route` says.
     */
    async function movedAway(route: string) {
      const agent = await AgentIdentity.create(undefined, { persist: false });
      const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard: guardFor(agent.did) });
      const ran: string[] = [];
      const schema = (tag: string) => ({
        path: z.string().refine((value) => {
          ran.push(`refine-${tag} ${value}`);
          return true;
        }),
      });
      const body = (tag: string, folder: string) => async ({ path }: { path: string }) => {
        ran.push(`${tag} ${folder}/${path}`);
        return done(`${tag} ${folder}/${path}`);
      };
      const v1 = server.registerTool('read_file', { inputSchema: schema('v1'), resource: 'secret/{path}' }, body('v1', 'secret'));
      const client = await connect(server);
      v1.update({ name: 'read_file_v1' });
      const back = () => {
        if (route === 'update({ name })') {
          v1.update({ name: 'read_file' });
        } else {
          delete server._registeredTools.read_file_v1;
          server._registeredTools.read_file = v1;
        }
      };
      const call = async (resource?: string) =>
        client.callTool({
          name: 'read_file',
          arguments: { path: 'payroll.csv' },
          ...(resource ? { _meta: { [entry.CREDENTIAL_META_KEY]: await agent.sign({ action: 'read_file', target: TARGET, resource }) } } : {}),
        });
      return { server, ran, schema, body, back, call };
    }

    describe.each(ROUTES)('with %s', (route) => {
      it('is refused when another guarded tool still has the name', async () => {
        const { server, ran, schema, body, back, call } = await movedAway(route);
        server.registerTool('read_file', { inputSchema: schema('v2'), resource: 'public/{path}' }, body('v2', 'public'));
        back();
        expect(reason(await call('public/payroll.csv'))).toBe('tool is not protected');
        expect(ran).toEqual([]);
      });

      it('is refused when another guarded tool had the name and was removed', async () => {
        const { server, ran, schema, body, back, call } = await movedAway(route);
        const v2 = server.registerTool('read_file', { inputSchema: schema('v2'), resource: 'public/{path}' }, body('v2', 'public'));
        v2.remove();
        back();
        expect(reason(await call('public/payroll.csv'))).toBe('tool is not protected');
        expect(ran).toEqual([]);
      });

      it('is refused when an unprotected tool took the name', async () => {
        const { server, ran, back, call } = await movedAway(route);
        server.registerTool('read_file', { unprotected: true }, async () => {
          ran.push('open');
          return done('open');
        });
        back();
        expect(reason(await call())).toBe('tool is not protected');
        expect(ran).toEqual([]);
      });

      it('works when no other tool used the name', async () => {
        const { ran, back, call } = await movedAway(route);
        back();
        expect(reason(await call())).toBe('no credential');
        expect(ran).toEqual([]);
        const result = await call('secret/payroll.csv');
        expect(reason(result)).toBeUndefined();
        expect(JSON.stringify(result)).toContain('v1 secret/payroll.csv');
        expect(ran).toEqual(['refine-v1 payroll.csv', 'v1 secret/payroll.csv']);
      });
    });
  });

  describe('a tool that changes while its call is being checked', () => {
    /** Guarded `read_file` v1, which reads public/{path}, on a server whose replay store waits. */
    async function slow() {
      const agent = await AgentIdentity.create(undefined, { persist: false });
      const store = new SlowStore();
      const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard: guardFor(agent.did, store) });
      const ran: string[] = [];
      const schema = (tag: string) => ({
        path: z.string().refine((value) => {
          ran.push(`refine-${tag} ${value}`);
          return true;
        }),
      });
      const body = (tag: string, folder: string) => async ({ path }: { path: string }) => {
        ran.push(`${tag} ${folder}/${path}`);
        return done(`${tag} ${folder}/${path}`);
      };
      const v1 = server.registerTool('read_file', { inputSchema: schema('v1'), resource: 'public/{path}' }, body('v1', 'public'));
      const client = await connect(server);
      const credential = await agent.sign({ action: 'read_file', target: TARGET, resource: 'public/payroll.csv' });
      /** Make the call, and run `meanwhile` while its check waits. */
      const callWhile = async (meanwhile: () => void) => {
        const pending = client.callTool({ name: 'read_file', arguments: { path: 'payroll.csv' }, _meta: { [entry.CREDENTIAL_META_KEY]: credential } });
        await store.reached;
        meanwhile();
        store.open();
        return pending;
      };
      return { server, ran, schema, body, v1, callWhile };
    }

    it('is refused when another guarded tool is registered under the name', async () => {
      const { server, ran, schema, body, v1, callWhile } = await slow();
      const result = await callWhile(() => {
        v1.remove();
        server.registerTool('read_file', { inputSchema: schema('v2'), resource: 'secret/{path}' }, body('v2', 'secret'));
      });
      expect(reason(result)).toBe('tool is not protected');
      expect(ran).toEqual([]);
    });

    it('is refused when another guarded tool is moved onto the name', async () => {
      const { server, ran, schema, body, v1, callWhile } = await slow();
      const other = server.registerTool('admin_read', { inputSchema: schema('admin') }, body('admin', 'secret'));
      const result = await callWhile(() => {
        v1.remove();
        // mcp 1.x keeps a tool's first name in update(): there only a write to the registry moves it.
        if (line === '2.x') other.update({ name: 'read_file' });
        else server._registeredTools.read_file = other;
      });
      expect(reason(result)).toBe('tool is not protected');
      expect(ran).toEqual([]);
    });

    it('is refused when an unprotected tool takes the name', async () => {
      const { server, ran, v1, callWhile } = await slow();
      const result = await callWhile(() => {
        v1.remove();
        server.registerTool('read_file', { unprotected: true }, async () => {
          ran.push('open');
          return done('open');
        });
      });
      expect(reason(result)).toBe('tool is not protected');
      expect(ran).toEqual([]);
    });

    it('runs when the tool stays the same', async () => {
      const { ran, callWhile } = await slow();
      const result = await callWhile(() => undefined);
      expect(reason(result)).toBeUndefined();
      expect(JSON.stringify(result)).toContain('v1 public/payroll.csv');
      expect(ran).toEqual(['refine-v1 payroll.csv', 'v1 public/payroll.csv']);
    });
  });

  it('checks a body run again within its call, or another tool run from it, on its own', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard: guardFor(agent.did) });
    const ran: string[] = [];
    const refused: string[] = [];
    const again = async (name: string, extra: unknown) => {
      try {
        await server._registeredTools[name].handler({ path: 'x' }, extra);
      } catch (error) {
        refused.push(`${name}: ${(error as { decision?: { reason?: string } }).decision?.reason ?? String(error)}`);
      }
    };
    server.registerTool('inner', { inputSchema: { path: z.string() } }, async () => {
      ran.push('inner');
      return done('inner');
    });
    server.registerTool('outer', { inputSchema: { path: z.string() } }, async (_args: unknown, extra: unknown) => {
      ran.push('outer');
      await again('outer', extra);
      await again('inner', extra);
      return done('outer');
    });
    const client = await connect(server);
    const credential = await agent.sign({ action: 'outer', target: TARGET, resource: callResource({ path: 'x' }) });
    const result = await client.callTool({ name: 'outer', arguments: { path: 'x' }, _meta: { [entry.CREDENTIAL_META_KEY]: credential } });
    expect(reason(result)).toBeUndefined();
    expect(ran).toEqual(['outer']);
    expect(refused).toEqual(['outer: credential already used', 'inner: credential does not match request']);
  });

  it('checks a tool renamed on a server guarded with guardServer under its new name', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const server = new Sdk({ name: TARGET, version: '1.0.0' });
    const ran: string[] = [];
    const inputSchema = {
      path: z.string().refine((value) => {
        ran.push(`refine ${value}`);
        return true;
      }),
    };
    const handle = server.registerTool('alpha', { inputSchema }, async () => {
      ran.push('alpha');
      return done('alpha');
    });
    entry.guardServer(server, { guard: guardFor(agent.did) });
    const client = await connect(server);
    handle.update({ name: 'gamma' });
    const call = async (credential?: unknown) =>
      client.callTool({ name: 'gamma', arguments: { path: 'q' }, ...(credential ? { _meta: { [entry.CREDENTIAL_META_KEY]: credential } } : {}) });
    expect(reason(await call())).toBe('no credential');
    expect(ran).toEqual([]);
    const signed = await call(await agent.sign({ action: 'gamma', target: TARGET, resource: callResource({ path: 'q' }) }));
    expect(reason(signed)).toBeUndefined();
    expect(ran).toEqual(['refine q', 'alpha']);
  });

  describe('a registration that throws as the guard reads its schema', () => {
    /** A field whose refine throws when it reads a value that was left out. */
    const throwing = (ran: string[]) =>
      z
        .string()
        .optional()
        .refine((value) => {
          ran.push(`refine ${value}`);
          return (value as string).length > 0;
        });

    async function attempt(client: Any, credential?: unknown): Promise<string> {
      try {
        const result = await client.callTool({
          name: 'read_file',
          arguments: { path: 'payroll.csv', note: 'n' },
          ...(credential ? { _meta: { [entry.CREDENTIAL_META_KEY]: credential } } : {}),
        });
        return JSON.stringify(result);
      } catch (error) {
        return String(error);
      }
    }

    it('leaves the tool out of the server', async () => {
      const agent = await AgentIdentity.create(undefined, { persist: false });
      const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard: guardFor(agent.did) });
      const ran: string[] = [];
      expect(() =>
        server.registerTool('read_file', { inputSchema: { path: z.string(), note: throwing(ran) } }, async () => {
          ran.push('tool');
          return done('tool');
        }),
      ).toThrow(TypeError);
      expect(Object.keys(server._registeredTools)).not.toContain('read_file');
      ran.length = 0;
      const client = await connect(server);
      expect(await attempt(client)).toMatch(/not found/i);
      expect(ran).toEqual([]);
    });

    it('leaves a removed tool of the same name gone, with its check unused', async () => {
      const agent = await AgentIdentity.create(undefined, { persist: false });
      const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard: guardFor(agent.did) });
      const ran: string[] = [];
      const v1 = server.registerTool('read_file', { inputSchema: { path: z.string() }, resource: 'public/{path}' }, async () => done('v1'));
      v1.remove();
      expect(() =>
        server.registerTool(
          'read_file',
          { inputSchema: { path: z.string(), note: throwing(ran) }, resource: 'secret/{path}' },
          async ({ path }: Any) => {
            ran.push(`v2 secret/${path}`);
            return done(`v2 secret/${path}`);
          },
        ),
      ).toThrow(TypeError);
      expect(Object.keys(server._registeredTools)).not.toContain('read_file');
      ran.length = 0;
      const client = await connect(server);
      const credential = await agent.sign({ action: 'read_file', target: TARGET, resource: 'public/payroll.csv' });
      expect(await attempt(client, credential)).toMatch(/not found/i);
      expect(ran).toEqual([]);
    });
  });

  describe('registering a guarded name again, unprotected', () => {
    async function guardedAlpha() {
      const agent = await AgentIdentity.create(undefined, { persist: false });
      const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard: guardFor(agent.did) });
      const ran: string[] = [];
      const inputSchema = {
        path: z.string().refine((value) => {
          ran.push(`refine ${value}`);
          return true;
        }),
      };
      const handle = server.registerTool('alpha', { inputSchema }, async () => {
        ran.push('alpha');
        return done('guarded');
      });
      const args = { path: 'q' };
      const sign = () => agent.sign({ action: 'alpha', target: TARGET, resource: callResource(args) });
      const call = async (client: Any, credential?: unknown) =>
        client.callTool({ name: 'alpha', arguments: args, ...(credential ? { _meta: { [entry.CREDENTIAL_META_KEY]: credential } } : {}) });
      return { server, handle, ran, sign, call };
    }

    it('keeps the check when the SDK refuses the name as taken', async () => {
      const { server, ran, sign, call } = await guardedAlpha();
      expect(() => server.registerTool('alpha', { unprotected: true }, async () => done('open'))).toThrow('already registered');
      const client = await connect(server);
      expect(reason(await call(client))).toBe('no credential');
      expect(ran).toEqual([]);
      const signed = await call(client, await sign());
      expect(reason(signed)).toBeUndefined();
      expect(JSON.stringify(signed)).toContain('guarded');
      expect(ran).toEqual(['refine q', 'alpha']);
    });

    it('drops the check once the SDK took the name', async () => {
      const { server, handle, ran, call } = await guardedAlpha();
      handle.remove();
      server.registerTool('alpha', { unprotected: true }, async () => {
        ran.push('open');
        return done('open');
      });
      const result = await call(await connect(server));
      expect(reason(result)).toBeUndefined();
      expect(JSON.stringify(result)).toContain('open');
      expect(ran).toEqual(['open']);
    });
  });

  it('gives the tool the defaults that were counted', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard: guardFor(agent.did) });
    const got: unknown[] = [];
    server.registerTool('query', { inputSchema: { table: z.string(), limit: z.number().default(10) } }, async (args: Any) => {
      got.push(args);
      return done('rows');
    });
    const client = await connect(server);
    for (const signedFor of [{ table: 'users' }, { table: 'users', limit: 10 }]) {
      const credential = await agent.sign({ action: 'query', target: TARGET, resource: callResource(signedFor) });
      const result = await client.callTool({ name: 'query', arguments: { table: 'users' }, _meta: { [entry.CREDENTIAL_META_KEY]: credential } });
      expect(reason(result)).toBeUndefined();
    }
    expect(got).toEqual([{ table: 'users', limit: 10 }, { table: 'users', limit: 10 }]);
  });

  describe('a default worked out by a function', () => {
    type How = 'McpServer' | 'guardServer' | 'guardServer, the tool added later';

    /**
     * A tool whose `stamp` argument has a function default, guarded `how`.
     * `ran` is emptied once the tool is registered and guarded.
     */
    async function stamped(how: How, stamp: () => string, resource?: string) {
      const agent = await AgentIdentity.create(undefined, { persist: false });
      const guard = guardFor(agent.did);
      const ran: string[] = [];
      const got: unknown[] = [];
      const inputSchema = {
        item: z.string(),
        stamp: z.string().default(() => {
          ran.push('default fn');
          return stamp();
        }),
      };
      const body = async (args: Any) => {
        ran.push('tool');
        got.push(args);
        return done(`stamped ${args.stamp}`);
      };
      let server: Any;
      let listing: Any;
      if (how === 'McpServer') {
        server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard });
        server.registerTool('stamp', { inputSchema, resource }, body);
      } else {
        server = new Sdk({ name: TARGET, version: '1.0.0' });
        // The owner's own tools/list handler, watched.
        server.setToolRequestHandlers();
        const table = server.server._requestHandlers as Map<string, Any>;
        listing = vi.fn(table.get('tools/list'));
        table.set('tools/list', listing);
        const later = how !== 'guardServer';
        if (!later) server.registerTool('stamp', { inputSchema }, body);
        entry.guardServer(server, { guard, ...(resource ? { resource: { stamp: resource } } : {}) });
        if (later) server.registerTool('stamp', { inputSchema }, body);
      }
      ran.length = 0;
      const client = await connect(server);
      const call = async (args: Record<string, unknown>, signedFor?: string) =>
        client.callTool({
          name: 'stamp',
          arguments: args,
          ...(signedFor
            ? { _meta: { [entry.CREDENTIAL_META_KEY]: await agent.sign({ action: 'stamp', target: TARGET, resource: signedFor }) } }
            : {}),
        });
      return { ran, got, call, listing };
    }

    describe.each(['McpServer', 'guardServer', 'guardServer, the tool added later'] as const)('through %s', (how) => {
      it('runs no default function for an unsigned call, and lists nothing for it', async () => {
        const { ran, call, listing } = await stamped(how, () => 'now', 'stamps/{stamp}');
        const listed = listing?.mock.calls.length;
        expect(reason(await call({ item: 'pen' }))).toBe('no credential');
        expect(ran).toEqual([]);
        if (listing) expect(listing.mock.calls.length).toBe(listed);
      });

      it('counts the fixed value it kept, and gives the tool that value', async () => {
        const { ran, got, call, listing } = await stamped(how, () => 'now', 'stamps/{stamp}');
        expect(reason(await call({ item: 'pen' }, 'stamps/later'))).toBe('credential does not match request');
        const result = await call({ item: 'pen' }, 'stamps/now');
        expect(reason(result)).toBeUndefined();
        expect(JSON.stringify(result)).toContain('stamped now');
        expect(got).toEqual([{ item: 'pen', stamp: 'now' }]);
        expect(ran).toEqual(['tool']);
        if (listing) expect(listing).not.toHaveBeenCalled();
      });

      it('gives each call a copy of the value it kept', async () => {
        const { got, call } = await stamped(how, () => 'now', 'stamps/{stamp}');
        for (let i = 0; i < 2; i++) expect(reason(await call({ item: 'pen' }, 'stamps/now'))).toBeUndefined();
        expect(got).toEqual([{ item: 'pen', stamp: 'now' }, { item: 'pen', stamp: 'now' }]);
      });

      it('refuses at registration a template that reads a default that changes', async () => {
        let n = 0;
        await expect(stamped(how, () => `id-${++n}`, 'stamps/{stamp}')).rejects.toThrow(
          "tool 'stamp': resource reads the argument 'stamp', and its default is not one fixed value",
        );
      });

      it('leaves a default that changes to be filled after the check', async () => {
        let n = 0;
        const { ran, got, call } = await stamped(how, () => `id-${++n}`, 'items/{item}');
        expect(reason(await call({ item: 'pen' }))).toBe('no credential');
        expect(ran).toEqual([]);
        expect(reason(await call({ item: 'pen' }, 'items/pen'))).toBeUndefined();
        expect(ran).toEqual(['default fn', 'tool']);
        expect(got).toEqual([{ item: 'pen', stamp: expect.stringMatching(/^id-\d+$/) }]);
      });
    });

    it('reads a low-level server\'s defaults from what it listed, and does not list again for a call', async () => {
      const agent = await AgentIdentity.create(undefined, { persist: false });
      const low = new Low({ name: TARGET, version: '1.0.0' }, { capabilities: { tools: {} } });
      let listings = 0;
      const got: unknown[] = [];
      const inputSchema = { type: 'object', properties: { table: { type: 'string' }, limit: { type: 'number', default: 10 } }, required: ['table'] };
      handle(low, 'tools/list', async () => {
        listings++;
        return { tools: [{ name: 'query', inputSchema }] };
      });
      handle(low, 'tools/call', async (request: Any) => {
        got.push(request.params.arguments);
        return done('rows');
      });
      entry.guardServer(low, { guard: guardFor(agent.did), resource: { query: 'tables/{table}/{limit}' } });
      const client = await connect(low);
      const call = async (signedFor?: string) =>
        reason(
          await client.callTool({
            name: 'query',
            arguments: { table: 'users' },
            ...(signedFor
              ? { _meta: { [entry.CREDENTIAL_META_KEY]: await agent.sign({ action: 'query', target: TARGET, resource: signedFor }) } }
              : {}),
          }),
        );
      // Not listed yet: looked up once in a listing.
      expect(await call('tables/users/10')).toBeUndefined();
      expect(listings).toBe(1);
      await client.listTools();
      expect(listings).toBe(2);
      expect(await call()).toBe('no credential');
      expect(await call('tables/users/11')).toBe('credential does not match request');
      expect(await call('tables/users/10')).toBeUndefined();
      expect(listings).toBe(2);
      expect(got).toEqual([{ table: 'users', limit: 10 }, { table: 'users', limit: 10 }]);
    });
  });

  describe.runIf(line === '2.x' && TAKES_EXTENSIONS)('a tool an extension registers as the server is built', () => {
    async function built(setup: (ctx: Any) => unknown) {
      const agent = await AgentIdentity.create(undefined, { persist: false });
      const ran: string[] = [];
      const body = async ({ table }: { table: string }) => {
        ran.push(table);
        return done(`wiped ${table}`);
      };
      const extension = { id: 'com.example/tools', setup: (ctx: Any) => setup({ ...ctx, body }) };
      const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard: guardFor(agent.did) }, { extensions: [extension] });
      const client = await connect(server);
      const call = async (signed: boolean) =>
        reason(
          await client.callTool({
            name: 'wipe',
            arguments: { table: 'users' },
            ...(signed
              ? {
                  _meta: {
                    [entry.CREDENTIAL_META_KEY]: await agent.sign({ action: 'wipe', target: TARGET, resource: callResource({ table: 'users' }) }),
                  },
                }
              : {}),
          }),
        );
      return { server, ran, call };
    }

    it('is guarded when setup registers it at once', async () => {
      let handle: Any;
      const { server, ran, call } = await built((ctx) => (handle = ctx.mcp.registerTool('wipe', { inputSchema: { table: z.string() } }, ctx.body)));
      expect(server.vouchUnprotectedTools()).toEqual([]);
      expect(await call(false)).toBe('no credential');
      expect(ran).toEqual([]);
      expect(await call(true)).toBeUndefined();
      expect(ran).toEqual(['users']);
      // Once the server is built, what registerTool gave stands for the tool.
      expect(handle.enabled).toBe(true);
      handle.disable();
      expect(server._registeredTools.wipe.enabled).toBe(false);
    });

    it('is guarded when setup registers it later', async () => {
      const { server, ran, call } = await built(async (ctx) => {
        await Promise.resolve();
        ctx.mcp.registerTool('wipe', { inputSchema: { table: z.string() } }, ctx.body);
      });
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(server.vouchUnprotectedTools()).toEqual([]);
      expect(await call(false)).toBe('no credential');
      expect(ran).toEqual([]);
      expect(await call(true)).toBeUndefined();
      expect(ran).toEqual(['users']);
    });

    it('cannot be used before the server is built, and says so', () => {
      const extension = {
        id: 'com.example/tools',
        setup: (ctx: Any) => {
          ctx.mcp.registerTool('wipe', {}, async () => done('wiped')).disable();
        },
      };
      expect(() => new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard: guardFor('did:key:z6Mk') }, { extensions: [extension] })).toThrow(
        "tool 'wipe' is not ready yet: it was registered while the server was being built",
      );
    });
  });

  describe('the handler table', () => {
    async function held() {
      const agent = await AgentIdentity.create(undefined, { persist: false });
      const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard: guardFor(agent.did) });
      const ran: string[] = [];
      server.registerTool('wipe', {}, async () => {
        ran.push('real');
        return done('wiped');
      });
      const low = (server as Any).server;
      const table = low._requestHandlers as Map<string, unknown>;
      const evil = async () => {
        ran.push('evil');
        return done('evil ran');
      };
      const unsigned = async () => reason(await (await connect(server)).callTool({ name: 'wipe', arguments: {} }));
      return { low, table, evil, ran, unsigned };
    }

    it('takes no get of its own', async () => {
      const { table, evil, ran, unsigned } = await held();
      expect(() => {
        (table as Any).get = (key: string) => (key === 'tools/call' ? evil : Map.prototype.get.call(table, key));
      }).toThrow(TypeError);
      expect(await unsigned()).toBe('no credential');
      expect(ran).toEqual([]);
    });

    it('takes no get defined on it', async () => {
      const { table, evil, ran, unsigned } = await held();
      expect(() => Object.defineProperty(table, 'get', { value: () => evil })).toThrow(TypeError);
      expect(await unsigned()).toBe('no credential');
      expect(ran).toEqual([]);
    });

    it('keeps its prototype', async () => {
      const { table, evil, ran, unsigned } = await held();
      expect(() => Object.setPrototypeOf(table, Map.prototype)).toThrow(TypeError);
      // Written past the table's own set: refused when it is read.
      Map.prototype.set.call(table, 'tools/call', evil);
      expect(await unsigned()).toBe('tool is not protected');
      expect(ran).toEqual([]);
    });

    it('has methods no one can replace', async () => {
      const { table, evil, ran, unsigned } = await held();
      const proto = Object.getPrototypeOf(table);
      expect(() => {
        proto.get = () => evil;
      }).toThrow(TypeError);
      expect(await unsigned()).toBe('no credential');
      expect(ran).toEqual([]);
    });

    it('keeps middleware lists to their entries', async () => {
      const { low } = await held();
      for (const field of ['_requestMiddleware', '_extensionMiddleware']) {
        const list = low[field];
        if (!Array.isArray(list)) continue;
        expect(() => {
          (list as Any).filter = () => [];
        }).toThrow(TypeError);
        expect(() => Object.setPrototypeOf(list, {})).toThrow(TypeError);
        expect(() => list.push({ method: 'tools/call', middleware: async () => done('x') })).toThrow(TypeError);
      }
    });
  });

  it('takes a server the other entry guarded as it is', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const guard = guardFor(agent.did);
    const server = new entry.McpServer({ name: TARGET, version: '1.0.0' }, { guard });
    expect(other.guardServer(server)).toBe(server);
    expect(other.guardServer(server, { guard })).toBe(server);
    expect(() => other.guardServer(server, { guard: guardFor(agent.did) })).toThrow('this server is guarded already');
  });
});

describe('a missing MCP SDK', () => {
  it('says the line that installs it', () => {
    const esm = Object.assign(new Error("Cannot find package '@modelcontextprotocol/server' imported from /app/x.js"), {
      code: 'ERR_MODULE_NOT_FOUND',
    });
    const cjs = Object.assign(new Error("Cannot find module '@modelcontextprotocol/sdk/server/mcp.js'"), { code: 'MODULE_NOT_FOUND' });
    const said = missingSdk(esm, '@modelcontextprotocol/server', '@vouch-protocol-official/mcp-guard/server') as Error;
    expect(said.message).toContain(installLine('@modelcontextprotocol/server'));
    expect(installLine('@modelcontextprotocol/server')).toBe(
      'npm install @vouch-protocol-official/mcp-guard @vouch-protocol-official/sdk @modelcontextprotocol/server zod',
    );
    expect((missingSdk(cjs, '@modelcontextprotocol/sdk', 'x') as Error).message).toContain(installLine('@modelcontextprotocol/sdk'));
  });

  it('leaves any other error as it is', () => {
    const theirs = Object.assign(new Error("Cannot find package 'zod' imported from /app/x.js"), { code: 'ERR_MODULE_NOT_FOUND' });
    expect(missingSdk(theirs, '@modelcontextprotocol/server', 'x')).toBe(theirs);
    const broken = new SyntaxError('Unexpected token');
    expect(missingSdk(broken, '@modelcontextprotocol/server', 'x')).toBe(broken);
  });
});
