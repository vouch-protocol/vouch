/**
 * The guard refuses `*` in a value a template puts in place by itself, so it
 * holds beside any release of the SDK, even one whose `callResource` fills
 * `*` as it is.
 */

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { AgentIdentity, Guard, MemoryReplayStore, callResource, policyFromObject } from '@vouch-protocol-official/sdk';
import { beforeEach, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { CREDENTIAL_META_KEY, McpServer } from './index.js';

vi.mock('@vouch-protocol-official/sdk', async (importOriginal) => {
  const sdk = await importOriginal<typeof import('@vouch-protocol-official/sdk')>();
  const SWAP = 'zSTARz';
  // An SDK release that fills `*` into a template as it is.
  const fillsStars = (args: Record<string, unknown>, resource?: Parameters<typeof sdk.callResource>[1]): string => {
    // A resource function's result, as it is.
    if (typeof resource === 'function') return resource(args);
    if (typeof resource !== 'string') return sdk.callResource(args, resource);
    const swapped = Object.fromEntries(
      Object.entries(args).map(([k, v]) => [k, typeof v === 'string' ? v.split('*').join(SWAP) : v]),
    );
    return sdk.callResource(swapped, resource).split(SWAP).join('*');
  };
  return { ...sdk, callResource: fillsStars };
});

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});

it('the stand-in SDK fills a star as it is', () => {
  expect(callResource({ id: '*' }, 'calendar/{id}')).toBe('calendar/*');
});

it('the stand-in SDK passes a function result with a star as it is', () => {
  expect(callResource({ id: '*' }, (a) => `calendar/${String(a.id)}`)).toBe('calendar/*');
});

it('refuses a star in a resource function result whatever the SDK gives', async () => {
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const policy = policyFromObject(
    {
      version: 1,
      target: 'calendar',
      trust: { issuers: [agent.did] },
      checks: { revocation: false },
      rules: [{ did: agent.did, allow: [{ action: '*', resource: 'calendar/*' }] }],
    },
    { env: {} },
  );
  const guard = new Guard(policy, { replayStore: new MemoryReplayStore() });
  const server = new McpServer({ name: 'calendar', version: '1.0.0' }, { guard });
  const ran: string[] = [];
  server.registerTool(
    'remove',
    { inputSchema: { id: z.string() }, resource: (a: Record<string, unknown>) => `calendar/${String(a.id)}` },
    async ({ id }: { id: string }) => {
      ran.push(id);
      return { content: [{ type: 'text' as const, text: id }] };
    },
  );
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: 'c', version: '1.0.0' });
  await client.connect(clientSide);
  const call = async (id: string) => {
    const credential = await agent.sign({ action: 'remove', target: 'calendar', resource: `calendar/${id}` });
    const r = (await client.callTool({ name: 'remove', arguments: { id }, _meta: { [CREDENTIAL_META_KEY]: credential } })) as {
      isError?: boolean;
      content: Array<{ text: string }>;
    };
    const text = r.content[0].text;
    return r.isError ? (JSON.parse(text.slice(text.indexOf('{'))) as { reason: string; detail?: string }) : undefined;
  };
  for (const id of ['*', '**', 'q*']) {
    const refused = await call(id);
    expect(refused?.reason).toBe('credential does not match request');
    expect(refused?.detail).toContain('a resource function gives one name');
  }
  expect(ran).toEqual([]);
  expect(await call('work')).toBeUndefined();
  expect(ran).toEqual(['work']);
  await client.close();
});

it('refuses a star in an argument whatever the SDK fills', async () => {
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const policy = policyFromObject(
    {
      version: 1,
      target: 'calendar',
      trust: { issuers: [agent.did] },
      checks: { revocation: false },
      rules: [{ did: agent.did, allow: [{ action: '*', resource: 'calendar/*' }] }],
    },
    { env: {} },
  );
  const guard = new Guard(policy, { replayStore: new MemoryReplayStore() });
  const server = new McpServer({ name: 'calendar', version: '1.0.0' }, { guard });
  const ran: string[] = [];
  server.registerTool('read', { inputSchema: { id: z.string() }, resource: 'calendar/{id}' }, async ({ id }: { id: string }) => {
    ran.push(id);
    return { content: [{ type: 'text' as const, text: id }] };
  });
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: 'c', version: '1.0.0' });
  await client.connect(clientSide);
  const call = async (id: string) => {
    const credential = await agent.sign({ action: 'read', target: 'calendar', resource: `calendar/${id}` });
    const r = (await client.callTool({ name: 'read', arguments: { id }, _meta: { [CREDENTIAL_META_KEY]: credential } })) as {
      isError?: boolean;
      content: Array<{ text: string }>;
    };
    const text = r.content[0].text;
    return r.isError ? (JSON.parse(text.slice(text.indexOf('{'))) as { reason: string; detail?: string }) : undefined;
  };
  for (const id of ['*', '**', 'q*']) {
    const refused = await call(id);
    expect(refused?.reason).toBe('credential does not match request');
    expect(refused?.detail).toContain("holds '*', which a rule reads as a pattern for many names");
  }
  expect(ran).toEqual([]);
  expect(await call('work')).toBeUndefined();
  expect(ran).toEqual(['work']);
  await client.close();
});
