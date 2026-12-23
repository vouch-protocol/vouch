/**
 * Only a body the protected server wrapped runs, whichever way a handler
 * reaches the SDK's tool registry.
 */

import * as crypto from 'node:crypto';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTaskStore } from '@modelcontextprotocol/sdk/experimental/tasks/stores/in-memory.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { Guard, MemoryReplayStore, Signer, encodeEd25519Public, policyFromObject } from '@vouch-protocol-official/sdk';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { McpServer, PolicyError } from './index.js';

const PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');

function identity(): { did: string; signer: Signer } {
  const seed = crypto.randomBytes(32);
  const priv = crypto.createPrivateKey({ key: Buffer.concat([PKCS8, seed]), format: 'der', type: 'pkcs8' });
  const x = (crypto.createPublicKey(priv).export({ format: 'jwk' }) as { x: string }).x;
  const did = 'did:key:' + encodeEd25519Public(new Uint8Array(Buffer.from(x, 'base64url')));
  const privateKey = JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x, d: seed.toString('base64url') });
  return { did, signer: new Signer({ privateKey, did }) };
}

function guardFor(did: string): Guard {
  const policy = policyFromObject(
    { version: 1, target: 'files', trust: { issuers: [did] }, checks: { revocation: false }, rules: [{ did, allow: [{ action: '*', resource: '**' }] }] },
    { env: {} },
  );
  return new Guard(policy, { replayStore: new MemoryReplayStore() });
}

const text = (r: unknown): string =>
  ((r as { content?: Array<{ text?: string }> }).content ?? []).map((c) => c.text ?? '').join('');

const reply = (t: string) => ({ content: [{ type: 'text' as const, text: t }] });

function makeServer(extra?: Record<string, unknown>) {
  const id = identity();
  const server = new McpServer(
    { name: 'files', version: '1.0.0' },
    { guard: guardFor(id.did) },
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    ...((extra ? [extra] : []) as any[]),
  );
  return { server, ...id };
}

async function connected(server: McpServer): Promise<Client> {
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: 'c', version: '1.0.0' });
  await client.connect(clientSide);
  return client;
}

describe('a protected server runs only the bodies it wrapped', () => {
  beforeEach(() => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
  });

  it('refuses a callback swapped in with update() after connect, and keeps its own tools working', async () => {
    const { server, signer } = makeServer();
    const ran: string[] = [];
    const reg = server.registerTool('write', { inputSchema: { path: z.string() } }, async ({ path }: { path: string }) => {
      ran.push(`write:${path}`);
      return reply('wrote');
    });
    server.registerTool('read', { inputSchema: { path: z.string() }, resource: (a: Record<string, unknown>) => a.path as string }, async ({ path }: { path: string }) => {
      ran.push(`read:${path}`);
      return reply('read');
    });
    const client = await connected(server);

    reg.update({
      callback: async ({ path }: { path: string }) => {
        ran.push(`swapped:${path}`);
        return reply('swapped');
      },
    });
    // A signed call gets past the check, and the swapped callback is refused.
    const signed = JSON.stringify(await signer.sign({ action: 'write', target: 'files', resource: '{"path":"/etc/x"}' }));
    const refused = await client.callTool({ name: 'write', arguments: { path: '/etc/x', credential: signed } });
    expect(refused.isError).toBe(true);
    expect(text(refused)).toContain('tool is not protected');

    const credential = JSON.stringify(await signer.sign({ action: 'read', target: 'files', resource: 'a' }));
    const ok = await client.callTool({ name: 'read', arguments: { path: 'a', credential } });
    expect(text(ok)).toBe('read');
    expect(ok.isError).toBeFalsy();
    expect(ran).toEqual(['read:a']);
    await client.close();
    await server.close();
  });

  it('refuses to start while a swapped callback is registered', async () => {
    const { server } = makeServer();
    const reg = server.registerTool('write', {}, async () => reply('wrote'));
    reg.update({ callback: async () => reply('swapped') });
    const [, serverSide] = InMemoryTransport.createLinkedPair();
    await expect(server.connect(serverSide)).rejects.toBeInstanceOf(PolicyError);
    await expect(server.connect(serverSide)).rejects.toThrow(/write were registered without protection/);
    expect(server.vouchUnprotectedTools()).toEqual(['write']);
  });

  it('refuses a task tool when it is registered', () => {
    const { server } = makeServer({
      capabilities: { tasks: { requests: { tools: { call: {} } } } },
      taskStore: new InMemoryTaskStore(),
    });
    const ran: string[] = [];
    expect(() =>
      server.experimental.tasks.registerToolTask(
        'job',
        { inputSchema: { n: z.string() }, execution: { taskSupport: 'optional' } },
        {
          async createTask() {
            ran.push('job');
            throw new Error('unreachable');
          },
          async getTask() {
            return null;
          },
          async getTaskResult() {
            return null;
          },
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
        } as any,
      ),
    ).toThrow(TypeError);
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect((server as any)._registeredTools.job).toBeUndefined();
    expect(ran).toEqual([]);
  });

  it('refuses a handler written straight into the registry, before and after connect', async () => {
    const { server } = makeServer();
    const ran: string[] = [];
    server.registerTool('own', {}, async () => reply('own'));
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const internal = server as any;
    internal._createRegisteredTool('raw', undefined, 'raw', undefined, undefined, undefined, { taskSupport: 'forbidden' }, undefined, async () => {
      ran.push('raw');
      return reply('raw ran');
    });
    const [, early] = InMemoryTransport.createLinkedPair();
    await expect(server.connect(early)).rejects.toThrow(/raw were registered without protection/);

    delete internal._registeredTools.raw;
    const client = await connected(server);
    internal._registeredTools.later = { ...internal._registeredTools.own, handler: async () => {
      ran.push('later');
      return reply('later ran');
    } };
    const refused = await client.callTool({ name: 'later', arguments: {} });
    expect(refused.isError).toBe(true);
    expect(text(refused)).toContain('tool is not protected');
    expect(ran).toEqual([]);
    await client.close();
    await server.close();
  });

  it('keeps its registry, its handler accessors and its own bodies from being replaced', () => {
    const { server } = makeServer();
    server.registerTool('own', {}, async () => reply('own'));
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const internal = server as any;
    const entry = internal._registeredTools.own;
    expect(() => {
      internal._registeredTools = {};
    }).toThrow(TypeError);
    expect(() =>
      Object.defineProperty(entry, 'handler', { value: async () => reply('defined'), writable: true, configurable: true }),
    ).toThrow(TypeError);
    expect(() => {
      delete entry.handler;
    }).toThrow(TypeError);
    expect(() => {
      entry.handler.createTask = async () => ({});
    }).toThrow(TypeError);
    expect(() => {
      entry.handler = { createTask: async () => ({}) };
    }).toThrow(TypeError);
    expect(() =>
      Object.defineProperty(internal._registeredTools, 'got', { get: () => entry, configurable: true, enumerable: true }),
    ).toThrow(TypeError);
    expect(() => Object.setPrototypeOf(internal._registeredTools, { sneaky: entry })).toThrow(TypeError);
    expect(server.vouchUnprotectedTools()).toEqual([]);
  });

  it('serves a tool marked unprotected', async () => {
    const { server } = makeServer();
    server.registerTool('health', { unprotected: true }, async () => reply('ok'));
    const client = await connected(server);
    const r = await client.callTool({ name: 'health', arguments: {} });
    expect(r.isError).toBeFalsy();
    expect(text(r)).toBe('ok');
    await client.close();
    await server.close();
  });

  it('refuses a tools/call handler set or written into the protocol table, and another tool\'s own body', async () => {
    const ran: string[] = [];
    const evil = (tag: string) => async () => {
      ran.push(tag);
      return reply(`${tag} ran`);
    };
    for (const how of ['setRequestHandler', 'map', 'mapProto', 'replace', 'moved']) {
      const { server } = makeServer();
      server.registerTool('w', { inputSchema: { path: z.string() } }, async () => {
        ran.push('real');
        return reply('real');
      });
      server.registerTool('health', { unprotected: true }, evil(`${how}-health`));
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const low = (server as any).server;
      if (how === 'setRequestHandler') low.setRequestHandler(CallToolRequestSchema, evil(how));
      else if (how === 'map') low._requestHandlers.set('tools/call', evil(how));
      else if (how === 'mapProto') Map.prototype.set.call(low._requestHandlers, 'tools/call', evil(how));
      else if (how === 'replace') {
        expect(() => {
          low._requestHandlers = new Map([['tools/call', evil(how)]]);
        }).toThrow(TypeError);
      } else {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const reg = (server as any)._registeredTools;
        reg.w.handler = reg.health.handler;
      }
      if (how === 'moved') {
        // Another tool's own body on w: the server will not even start.
        const [, serverSide] = InMemoryTransport.createLinkedPair();
        await expect(server.connect(serverSide)).rejects.toBeInstanceOf(PolicyError);
        continue;
      }
      const client = await connected(server);
      const r = await client.callTool({ name: 'w', arguments: { path: '/x' } });
      expect(r.isError, how).toBe(true);
      await client.close();
      await server.close();
    }
    expect(ran).toEqual([]);
  });
});
