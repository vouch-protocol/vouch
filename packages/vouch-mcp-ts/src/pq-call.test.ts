/**
 * Post-quantum calls to a guarded server, with the SDK's real defaults: each
 * call carries both proofs (Ed25519 and ML-DSA), the guard checks the ML-DSA
 * proof with the key its rules pin for the caller, and `postQuantum: false`
 * is the opt-out.
 */

import { Client as ClientOne } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport as TransportOne } from '@modelcontextprotocol/sdk/inMemory.js';
import {
  AgentIdentity,
  CallNotSent,
  Guard,
  MemoryReplayStore,
  Rules,
  Signer,
  callMcpTool,
  generateDidKeyIdentity,
} from '@vouch-protocol-official/sdk';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { useRealPostQuantumDefaults } from '../../sdk-ts/tests/pq-defaults-helper';
import { McpServer } from './index.js';

useRealPostQuantumDefaults();

const TARGET = 'crm';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

const text = (result: Any): string => (result?.content ?? []).map((c: Any) => c.text ?? '').join('');

let agent: AgentIdentity;
beforeEach(async () => {
  delete process.env.VOUCH_GRANT;
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  vi.spyOn(console, 'warn').mockImplementation(() => undefined);
  agent = await AgentIdentity.create(undefined, { persist: false });
});

/** Rules that let `did` call anything, with its keys pinned as given. */
function rules(did: string, mldsa?: string): Rules {
  return new Rules({ target: TARGET, issuers: [did], checks: { revocation: false } })
    .trustKey(did, did.slice('did:key:'.length), mldsa)
    .allow('*', { resource: '**' });
}

async function connect(ran: unknown[], policy: Rules): Promise<Any> {
  const server = new McpServer(
    { name: TARGET, version: '1.0.0' },
    { guard: new Guard(policy, { replayStore: new MemoryReplayStore() }) },
  );
  server.registerTool('read_customer', { inputSchema: { id: z.number() }, resource: 'customers/{id}' }, async ({ id }: Any) => {
    ran.push(id);
    return { content: [{ type: 'text' as const, text: `customer ${id}` }] };
  });
  const [here, there] = TransportOne.createLinkedPair();
  await server.connect(there);
  const client = new ClientOne({ name: 'c', version: '1.0.0' });
  await client.connect(here);
  return client;
}

describe('a post-quantum call to a guarded server', () => {
  it('runs, with the caller ML-DSA key pinned in the rules', async () => {
    const ran: unknown[] = [];
    const client = await connect(ran, rules(agent.did, agent.signer.publicKeyMLDSAMultikey()));
    expect(text(await callMcpTool(agent, client, 'read_customer', { id: 1 }, { target: TARGET }))).toBe('customer 1');
    expect(ran).toEqual([1]);
    await client.close();
  });

  it('is refused when the rules do not know the caller ML-DSA key', async () => {
    const ran: unknown[] = [];
    const client = await connect(ran, rules(agent.did));
    const result: Any = await callMcpTool(agent, client, 'read_customer', { id: 1 }, { target: TARGET });
    expect(result.isError).toBe(true);
    expect(text(result)).toContain('credential did not verify');
    expect(ran).toEqual([]);
    await client.close();
  });

  it('with postQuantum: false carries the Ed25519 proof alone, which a pinned ML-DSA key refuses', async () => {
    const ran: unknown[] = [];
    const client = await connect(ran, rules(agent.did, agent.signer.publicKeyMLDSAMultikey()));
    const result: Any = await callMcpTool(agent, client, 'read_customer', { id: 1 }, { target: TARGET, postQuantum: false });
    expect(result.isError).toBe(true);
    expect(text(result)).toContain('credential did not verify');
    expect(ran).toEqual([]);
    await client.close();
  });

  it('is not sent by an agent with no ML-DSA key, unless it opts out', async () => {
    const ran: unknown[] = [];
    const keys = await generateDidKeyIdentity({ postQuantum: false });
    const plain = Signer.fromKeypair(keys);
    const client = await connect(ran, rules(keys.did));
    await expect(callMcpTool(plain, client, 'read_customer', { id: 1 }, { target: TARGET })).rejects.toThrow(CallNotSent);
    await expect(callMcpTool(plain, client, 'read_customer', { id: 1 }, { target: TARGET })).rejects.toThrow(
      /holds no post-quantum key.*postQuantum: false/,
    );
    expect(ran).toEqual([]);
    // The guard requires the post-quantum proof by default, so the opted-out call is sent and refused there.
    const result: Any = await callMcpTool(plain, client, 'read_customer', { id: 2 }, { target: TARGET, postQuantum: false });
    expect(result.isError).toBe(true);
    expect(text(result)).toContain('credential did not verify');
    expect(ran).toEqual([]);
    await client.close();
  });
});
