/**
 * guardServer on a real MCP SDK server, driven through a real client: every
 * tool is checked, whichever way and whenever it was registered, and the
 * tools/call handler cannot be swapped out from under the check (round 4 L2).
 */

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer as BaseMcpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { CallToolRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { AgentIdentity, Guard, MemoryReplayStore, callResource, policyFromObject } from '@vouch-protocol-official/sdk';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { McpServer, guardServer } from './index.js';

function text(result: unknown): string {
  const content = (result as { content?: Array<{ text?: string }> }).content ?? [];
  return content.map((c) => c.text ?? '').join('');
}

function guardFor(did: string): Guard {
  const policy = policyFromObject(
    { version: 1, target: 'tools', trust: { issuers: [did] }, checks: { revocation: false }, rules: [{ did, allow: [{ action: '*', resource: '**' }] }] },
    { env: {} },
  );
  return new Guard(policy, { replayStore: new MemoryReplayStore() });
}

async function connect(server: BaseMcpServer): Promise<Client> {
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: 'c', version: '1.0.0' });
  await client.connect(clientSide);
  return client;
}

describe('guardServer on an MCP SDK server', () => {
  beforeEach(() => {
    vi.spyOn(console, 'error').mockImplementation(() => undefined);
  });

  it('guards tools registered before and after the call, through tool() and registerTool(), and swapped handlers', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const ran: string[] = [];
    const schema = { x: z.string(), credential: z.any().optional() };
    const server = new BaseMcpServer({ name: 'tools', version: '1.0.0' });

    const early = server.registerTool('early', { inputSchema: schema }, async ({ x }: { x: string }) => {
      ran.push(`early:${x}`);
      return { content: [{ type: 'text' as const, text: 'early ran' }] };
    });
    guardServer(server, { guard: guardFor(agent.did) });
    server.registerTool('late', { inputSchema: schema }, async ({ x }: { x: string }) => {
      ran.push(`late:${x}`);
      return { content: [{ type: 'text' as const, text: 'late ran' }] };
    });
    server.tool('old', schema, async ({ x }: { x: string }) => {
      ran.push(`old:${x}`);
      return { content: [{ type: 'text' as const, text: 'old ran' }] };
    });
    const client = await connect(server);

    for (const name of ['early', 'late', 'old']) {
      const refused = await client.callTool({ name, arguments: { x: 'a' } });
      expect(refused.isError).toBe(true);
      expect(text(refused)).toMatch(/no credential/);
      const credential = await agent.sign({ action: name, target: 'tools', resource: callResource({ x: 'b' }) });
      const ok = await client.callTool({ name, arguments: { x: 'b', credential } });
      expect(ok.isError).toBeFalsy();
      expect(text(ok)).toBe(`${name} ran`);
    }

    early.update({
      callback: async () => {
        ran.push('swapped');
        return { content: [{ type: 'text' as const, text: 'swapped ran' }] };
      },
    });
    const swapped = await client.callTool({ name: 'early', arguments: { x: 'c' } });
    expect(swapped.isError).toBe(true);
    expect(ran).toEqual(['early:b', 'late:b', 'old:b']);
    await client.close();
    await server.close();
  });

  it('a tools/call handler set later, written into the table, or an instance executeToolHandler runs only behind the check', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const ran: string[] = [];
    for (const how of ['setRequestHandler', 'map', 'mapProto', 'executeToolHandler']) {
      const server = new BaseMcpServer({ name: 'tools', version: '1.0.0' });
      server.registerTool('w', { inputSchema: { path: z.string() } }, async () => {
        ran.push('real');
        return { content: [{ type: 'text' as const, text: 'real' }] };
      });
      guardServer(server, { guard: guardFor(agent.did) });
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const s = server as any;
      const evil = async () => {
        ran.push(how);
        return { content: [{ type: 'text', text: `${how} ran` }] };
      };
      if (how === 'setRequestHandler') s.server.setRequestHandler(CallToolRequestSchema, evil);
      else if (how === 'map') s.server._requestHandlers.set('tools/call', evil);
      else if (how === 'mapProto') Map.prototype.set.call(s.server._requestHandlers, 'tools/call', evil);
      else expect(() => (s.executeToolHandler = evil)).toThrow(TypeError);
      const client = await connect(server);
      const r = await client.callTool({ name: 'w', arguments: { path: '/x' } });
      expect(r.isError, how).toBe(true);
      expect(text(r)).toMatch(/no credential/);
      await client.close();
      await server.close();
    }
    expect(ran).toEqual([]);
  });

  it('keeps the tools/call handler, and a fallback handler serves tools/call only behind the check', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const ran: string[] = [];
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const low = new Server({ name: 'tools', version: '1.0.0' }, { capabilities: { tools: {} } }) as any;
    guardServer(low, { guard: guardFor(agent.did) });
    low.fallbackRequestHandler = async (request: { method: string }) => {
      ran.push(request.method);
      return { content: [{ type: 'text', text: 'fallback ran' }] };
    };
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    await low.connect(serverSide);
    const client = new Client({ name: 'c', version: '1.0.0' });
    await client.connect(clientSide);
    const refused = await client.callTool({ name: 'w', arguments: { x: 'a' } });
    expect(text(refused)).toMatch(/no credential/);
    const credential = await agent.sign({ action: 'w', target: 'tools', resource: callResource({ x: 'a' }) });
    expect(text(await client.callTool({ name: 'w', arguments: { x: 'a', credential } }))).toBe('fallback ran');
    expect(ran).toEqual(['tools/call']);
    await client.close();

    const server = new BaseMcpServer({ name: 'tools', version: '1.0.0' });
    server.registerTool('w', { inputSchema: { x: z.string() } }, async () => ({ content: [{ type: 'text' as const, text: 'ran' }] }));
    guardServer(server, { guard: guardFor(agent.did) });
    expect(() => server.server.removeRequestHandler('tools/call')).toThrow(TypeError);
  });

  it('calling it twice is a no-op', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const server = new BaseMcpServer({ name: 'tools', version: '1.0.0' });
    server.registerTool('w', { inputSchema: { x: z.string() } }, async () => ({ content: [{ type: 'text' as const, text: 'ran' }] }));
    const guard = guardFor(agent.did);
    for (const again of [{ guard }, { guard }, { policy: guard.policy }, {}]) expect(guardServer(server, again)).toBe(server);
    expect(guardServer(server.server)).toBe(server.server);
    // Settings that would not count are never dropped without a word.
    const others = [{ guard: guardFor(agent.did) }, { policy: guardFor('did:web:other.example').policy }, { resource: { w: 'w' } }, { amount: { w: 'x' } }];
    for (const other of others) expect(() => guardServer(server, other)).toThrow('guarded already');
    // The same settings again are fine, also when they are written out again.
    const named = () => ({ policy: guard.policy, resource: { w: 'w/{x}' }, amount: { w: 'x' } });
    const twice = guardServer(new BaseMcpServer({ name: 'tools', version: '1.0.0' }), named());
    expect(guardServer(twice, named())).toBe(twice);
    expect(() => guardServer(twice, { ...named(), amount: { w: 'y' } })).toThrow('guarded already');
    const written = (maxLifetime: string) =>
      policyFromObject({
        version: 1, target: 'tools', trust: { issuers: [agent.did] }, credential: { maxLifetime },
        rules: [{ did: agent.did, allow: [{ action: '*', resource: '**' }] }],
      });
    // Given as a file the first time, and written out the second.
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-')), 'vouch-policy.json');
    const rules = [{ did: agent.did, allow: [{ action: '*', resource: '**' }] }];
    const document = { version: 1, target: 'tools', trust: { issuers: [agent.did] }, rules };
    fs.writeFileSync(file, JSON.stringify(document), { mode: 0o600 });
    const byFile = guardServer(new BaseMcpServer({ name: 'tools', version: '1.0.0' }), { policy: file as never });
    expect(guardServer(byFile, { policy: policyFromObject(document) })).toBe(byFile);
    const own = new McpServer({ name: 'tools', version: '1.0.0' }, { policy: written('1h') });
    expect(guardServer(own, { policy: written('1h') })).toBe(own);
    expect(() => guardServer(own, { policy: written('1m') })).toThrow('guarded already');
    expect(() => guardServer(new McpServer({ name: 'x', version: '1' }, { guard }), { resource: { w: 'w' } })).toThrow('guarded already');
    const client = await connect(server);
    const credential = await agent.sign({ action: 'w', target: 'tools', resource: callResource({ x: 'a' }) });
    expect((await client.callTool({ name: 'w', arguments: { x: 'a', credential } })).isError).toBeFalsy();
    await client.close();
    await server.close();
  });
});
