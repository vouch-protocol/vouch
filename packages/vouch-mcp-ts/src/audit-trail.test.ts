/**
 * Every guarded tool call is recorded in the guard's audit trail (new in
 * 4.5.0), allowed or refused, before the answer goes back. An entry never
 * holds the call's arguments: only what a tool's resource template made of
 * them.
 */

import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Agent, AuditTrail, Guard, callResource, policyFromObject } from '@vouch-protocol-official/sdk';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { McpServer, PolicyError } from './index.js';

const TARGET = 'shop';
const CREDENTIAL = 'com.vouch-protocol/credential';
const folders: string[] = [];

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  vi.spyOn(console, 'info').mockImplementation(() => undefined);
});

afterEach(() => {
  vi.restoreAllMocks();
});

afterAll(() => {
  for (const dir of folders) fs.rmSync(dir, { recursive: true, force: true });
});

function lines(file: string): Record<string, any>[] {
  return fs
    .readFileSync(file, 'utf8')
    .split('\n')
    .filter((line) => line !== '')
    .map((line) => JSON.parse(line));
}

async function served(agent: Agent, trail: string) {
  const policy = policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { issuers: [agent.did] },
      checks: { revocation: false },
      rules: [{ did: agent.did, allow: [{ action: '*', resource: '**' }] }],
    },
    { env: {} },
  );
  // The guard is built from the policy here, with the trail named in the server's options.
  const server = new McpServer({ name: TARGET, version: '1.0.0' }, { policy, audit: trail });
  server.registerTool('pay', { inputSchema: { card: z.string(), amount: z.number() } }, async () => ({
    content: [{ type: 'text' as const, text: 'paid' }],
  }));
  server.registerTool(
    'read_report',
    { inputSchema: { id: z.string(), token: z.string() }, resource: 'reports/{id}' },
    async () => ({ content: [{ type: 'text' as const, text: 'read' }] }),
  );
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: 'c', version: '1.0.0' });
  await client.connect(clientSide);
  return client;
}

describe('the audit trail of a guarded MCP server', () => {
  it('records every tool call, and never an argument that holds a secret', async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-audit-')));
    folders.push(dir);
    const trail = path.join(dir, 'audit.jsonl');
    const agent = await Agent.create(undefined, { persist: false });
    const client = await served(agent, trail);

    const pay = { card: '4111-SECRET-CARD', amount: 10 };
    const paid = await client.callTool({
      name: 'pay',
      arguments: pay,
      _meta: { [CREDENTIAL]: await agent.sign({ intent: { action: 'pay', target: TARGET, resource: callResource(pay) } } as never) },
    });
    expect(paid.isError).toBeFalsy();
    const refused = await client.callTool({ name: 'pay', arguments: { card: '5500-SECRET-OTHER', amount: 99 } });
    expect(refused.isError).toBe(true);
    const report = { id: 'q3', token: 'tok-SECRET-VALUE' };
    const read = await client.callTool({
      name: 'read_report',
      arguments: report,
      _meta: { [CREDENTIAL]: await agent.sign({ intent: { action: 'read_report', target: TARGET, resource: 'reports/q3' } } as never) },
    });
    expect(read.isError).toBeFalsy();

    const text = fs.readFileSync(trail, 'utf8');
    expect(text).not.toContain('SECRET');
    expect(text).not.toContain('4111');
    const got = lines(trail);
    expect(got).toHaveLength(3);
    expect(got[0]).toMatchObject({ action: 'pay', actor: agent.did, decision: 'allowed' });
    expect(got[0].resource).toBeUndefined();
    expect(got[1]).toMatchObject({ action: 'pay', decision: 'denied', metadata: { reason: 'no credential' } });
    expect(got[1].resource).toBeUndefined();
    // A resource template's resource is what the call acts on, and is shown.
    expect(got[2]).toMatchObject({ action: 'read_report', resource: 'reports/q3', decision: 'allowed' });
    expect(AuditTrail.read(trail).ok).toBe(true);
  });

  it('takes audit with a guard it builds, and refuses it beside a guard you built', () => {
    const policy = policyFromObject(
      {
        version: 1,
        target: TARGET,
        trust: { issuers: ['did:web:a.example'] },
        rules: [{ did: 'did:web:a.example', allow: [{ action: '*', resource: '**' }] }],
      },
      { env: {} },
    );
    const off = new McpServer({ name: TARGET, version: '1.0.0' }, { policy, audit: false });
    expect((off as unknown as { vouchGuard: Guard }).vouchGuard.auditPath).toBeNull();
    expect(
      () => new McpServer({ name: TARGET, version: '1.0.0' }, { guard: new Guard(policy, { audit: false }), audit: false }),
    ).toThrow(PolicyError);
  });
});
