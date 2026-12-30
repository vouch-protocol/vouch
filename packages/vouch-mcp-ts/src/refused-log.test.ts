/**
 * A refused call's tool name is the caller's own text, so the log shows a
 * short digest of it. A stranger cannot write a DID, or anything else, into
 * the owner's log by naming a tool.
 */

import * as crypto from 'node:crypto';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { AgentIdentity, Guard, MemoryReplayStore, policyFromObject } from '@vouch-protocol-official/sdk';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { McpServer } from './index.js';

const TARGET = 'shop';
const STRANGER = 'did:web:stranger.example:hello';
const digest = (text: string) => `sha256:${crypto.createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 16)}`;

afterEach(() => {
  vi.restoreAllMocks();
});

async function served() {
  const lines: string[] = [];
  vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => void lines.push(args.map(String).join(' ')));
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const policy = policyFromObject(
    { version: 1, target: TARGET, trust: { issuers: [agent.did] }, checks: { revocation: false }, rules: [{ did: agent.did, allow: [{ action: '*', resource: '**' }] }] },
    { env: {} },
  );
  const guard = new Guard(policy, { replayStore: new MemoryReplayStore() });
  const server = new McpServer({ name: TARGET, version: '1.0.0' }, { guard });
  const handle = server.registerTool('read_file', { inputSchema: { path: z.string() } }, async () => ({
    content: [{ type: 'text' as const, text: 'read' }],
  }));
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: 'c', version: '1.0.0' });
  await client.connect(clientSide);
  return { client, handle, lines };
}

describe('a refused call never logs the tool name as written', () => {
  it('for a tool the server does not list, the name stays out of the log', async () => {
    const { client, lines } = await served();
    const result = await client.callTool({ name: STRANGER, arguments: { path: 'did:web:stranger.example:res' } });
    expect(result.isError).toBe(true);
    expect(lines.join('\n')).not.toContain('stranger.example');
  });

  it('for a tool renamed after the server started', async () => {
    const { client, handle, lines } = await served();
    handle.update({ name: STRANGER });
    const result = await client.callTool({ name: STRANGER, arguments: { path: 'q' } });
    expect(JSON.stringify(result)).toContain('tool is not protected');
    expect(lines.join('\n')).not.toContain('stranger.example');
    expect(lines).toContain(`DENY   -  ${digest(STRANGER)}  -  tool is not protected`);
  });
});

describe('a refused call logs the resource digest and the arguments digest apart', () => {
  it('the path is a digest of its own, so a reader can check a guess', async () => {
    const lines: string[] = [];
    vi.spyOn(console, 'error').mockImplementation((...args: unknown[]) => void lines.push(args.map(String).join(' ')));
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const policy = policyFromObject(
      { version: 1, target: TARGET, trust: { issuers: [agent.did] }, checks: { revocation: false }, rules: [{ did: agent.did, allow: [{ action: '*', resource: '**' }] }] },
      { env: {} },
    );
    const guard = new Guard(policy, { replayStore: new MemoryReplayStore() });
    const server = new McpServer({ name: TARGET, version: '1.0.0' }, { guard });
    server.registerTool('read_file', { inputSchema: { path: z.string() }, resource: '{path}' }, async () => ({
      content: [{ type: 'text' as const, text: 'read' }],
    }));
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    await server.connect(serverSide);
    const client = new Client({ name: 'c', version: '1.0.0' });
    await client.connect(clientSide);
    const result = await client.callTool({ name: 'read_file', arguments: { path: 'secrets/keys.txt' } });
    expect(result.isError).toBe(true);
    const line = lines.find((l) => l.startsWith('DENY '));
    expect(line).toMatch(new RegExp(`^DENY   -  ${digest('read_file')}  ${digest('secrets/keys.txt')} args=sha256:[0-9a-f]{16}  no credential$`));
    expect(lines.join('\n')).not.toContain('secrets/keys.txt');
  });
});

describe('the same refusal before the guard is asked is counted, as the guard counts its own', () => {
  it('for a renamed tool: five lines in full, then one count line after ten seconds', async () => {
    const { client, handle, lines } = await served();
    const name = 'renamed_tool_for_counting';
    handle.update({ name });
    const deny = () => lines.filter((l) => l.startsWith('DENY') && l.includes(digest(name)));
    for (let n = 0; n < 20; n += 1) await client.callTool({ name, arguments: {} });
    expect(deny()).toHaveLength(5);
    expect(deny().every((l) => l === `DENY   -  ${digest(name)}  -  tool is not protected`)).toBe(true);
    const later = Date.now() + 11_000;
    vi.spyOn(Date, 'now').mockReturnValue(later);
    await client.callTool({ name, arguments: {} });
    expect(deny()[5]).toBe(
      `DENY x16  ${digest(name)}  tool is not protected  (the same refusal again; the audit trail has each call)`,
    );
  });

  it('with NODE_DEBUG=vouch, every line prints', async () => {
    const { client, handle, lines } = await served();
    const name = 'renamed_tool_with_debug';
    handle.update({ name });
    vi.stubEnv('NODE_DEBUG', 'vouch');
    try {
      for (let n = 0; n < 8; n += 1) await client.callTool({ name, arguments: {} });
    } finally {
      vi.unstubAllEnvs();
    }
    expect(lines.filter((l) => l.startsWith('DENY') && l.includes(digest(name)))).toHaveLength(8);
  });
});
