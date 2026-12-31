/**
 * The shared cases of test-vectors/resource-template/tool-call.json through a
 * real guarded server, on both lines of the MCP SDK: a credential for the
 * resource the case gives is accepted, and the tool runs with exactly the
 * arguments that were checked, its defaults included.
 */

import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { Client as ClientOne } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport as TransportOne } from '@modelcontextprotocol/sdk/inMemory.js';
import { Client as ClientTwo } from '@modelcontextprotocol/client';
import { InMemoryTransport as TransportTwo } from '@modelcontextprotocol/server';
import { AgentIdentity, Guard, MemoryReplayStore, Rules, canonicalizeToString } from '@vouch-protocol-official/sdk';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { McpServer as McpServerOne } from './index.js';
import { CREDENTIAL_META_KEY, McpServer as McpServerTwo } from './server.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Any = any;

const FILE = resolve(__dirname, '../../../test-vectors/resource-template/tool-call.json');
const cases: Any[] = existsSync(FILE) ? JSON.parse(readFileSync(FILE, 'utf-8')).cases : [];
const plain = (value: unknown): unknown => JSON.parse(JSON.stringify(value));

const LINES: [string, Any, Any, Any][] = [
  ['1.x', McpServerOne, ClientOne, TransportOne],
  ['2.x', McpServerTwo, ClientTwo, TransportTwo],
];

let agent: AgentIdentity;
beforeAll(async () => {
  vi.spyOn(console, 'warn').mockImplementation(() => undefined);
  agent = await AgentIdentity.create(undefined, { persist: false });
});
beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});

/** What the tool ran with, or undefined when the call was refused. */
async function run([, McpServer, Client, Transport]: Any, given: Any, resource: string, amount: unknown): Promise<unknown> {
  const params = JSON.parse(given.params);
  const args = { ...(params.arguments ?? {}) };
  delete args.credential;
  const named = [...(given.resource ?? '').matchAll(/\{(\w+)\}/g)].map((m) => m[1]);
  const shape = Object.fromEntries(
    [...Object.keys(args), ...named, given.amount]
      .filter((name) => typeof name === 'string')
      .map((name): [string, unknown] => [name, z.any().optional()]),
  );
  for (const [name, value] of Object.entries(given.schemaDefaults)) if (value !== null) shape[name] = z.any().default(value);

  const rules = new Rules({ target: 'files', issuers: [agent.did], checks: { revocation: false } }).allow('*', { resource: '**' });
  const server = new McpServer(
    { name: 'files', version: '1.0.0' },
    { guard: new Guard(rules, { replayStore: new MemoryReplayStore() }) },
  );
  let ran: unknown;
  server.registerTool(
    params.name,
    { inputSchema: shape, resource: given.resource ?? undefined, amount: given.amount ?? undefined },
    async (got: unknown) => {
      ran = plain(got);
      return { content: [{ type: 'text' as const, text: 'ran' }] };
    },
  );
  const [here, there] = Transport.createLinkedPair();
  await server.connect(there);
  const client = new Client({ name: 'c', version: '1.0.0' });
  await client.connect(here);
  const credential = await agent.sign({
    action: params.name,
    target: 'files',
    resource,
    ...(typeof amount === 'number' ? { amount } : {}),
  });
  const result: Any = await client.callTool({ name: params.name, arguments: args, _meta: { [CREDENTIAL_META_KEY]: credential } });
  await client.close();
  expect(result.isError === true).toBe(ran === undefined);
  return ran;
}

describe.each(LINES)('a tools/call on MCP %s', (...line) => {
  it('has the shared cases', () => expect(cases.length).toBeGreaterThan(0));
  for (const given of cases) {
    if (given.languages && !given.languages.includes('typescript')) {
      it.skip(`${given.name} (${given.why})`, () => undefined);
      continue;
    }
    it(given.name, async () => {
      if (given.expect.refused === true) {
        // Refused whatever its credential says: even one signed for the text
        // JavaScript makes of these arguments runs nothing.
        const { arguments: sent } = JSON.parse(given.params);
        const field = (given.resource ?? '').match(/\{(\w+)\}/)?.[1];
        const shown =
          field === undefined ? canonicalizeToString(sent) : given.resource.replace(`{${field}}`, String(sent[field]));
        expect(await run(line, given, shown, given.amount ?? undefined)).toBeUndefined();
        return;
      }
      const { call } = given.expect;
      if (call.resource === null) {
        // A tool with a `credential` argument of its own is refused when it is registered.
        const ran = await run(line, given, 'anything', call.amount).catch((e: Error) => {
          expect(e.message).toContain('has a `credential` argument of its own');
        });
        expect(ran).toBeUndefined();
        return;
      }
      for (const resource of new Set([call.resource, call.resourceAsSent ?? call.resource])) {
        const ran = await run(line, given, resource, call.amount);
        // An amount that is no number is refused, and so is a resource with a new line in it.
        const refused = typeof call.amount === 'string' || resource.includes('\n');
        expect(ran).toEqual(refused ? undefined : plain(given.expect.arguments));
      }
      // A credential for something else runs nothing.
      expect(await run(line, given, 'something else', call.amount)).toBeUndefined();
    });
  }
});
