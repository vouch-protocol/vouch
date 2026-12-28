/**
 * What a guarded server tells agents to sign, against the shared vectors at
 * test-vectors/tool-listing, which the Python guard made.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { Guard, policyFromObject } from '@vouch-protocol-official/sdk';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { credentialInstructions, guardServer } from './index.js';

type Obj = Record<string, any>;

const vector: Obj = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'tool-listing', 'vector.json'), 'utf8'),
);

const policy = {
  version: 1,
  target: 'files',
  trust: { allowAnyIssuer: true },
  rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
};

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});

/** The tool of a case, as the guarded server lists it. */
async function listed(given: Obj): Promise<Obj> {
  const server = new Server({ name: 'files', version: '1' }, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [structuredClone(given.tool)] }) as never);
  const setting = (value: unknown) => ({ [given.tool.name]: typeof value === 'string' ? value : () => '' }) as never;
  guardServer(server, {
    guard: new Guard(policyFromObject(policy)),
    credentialHint: given.hint,
    ...(given.resource === null ? {} : { resource: setting(given.resource) }),
    ...(given.amount === null ? {} : { amount: setting(given.amount) }),
  });
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const handler = (server as any)._requestHandlers.get('tools/list');
  const { tools } = await handler({ method: 'tools/list' }, {});
  return tools[0];
}

describe('a tool in the listing', () => {
  for (const given of vector.tools as Obj[]) {
    it(given.name, async () => {
      expect(await listed(given)).toEqual(given.listed);
    });
  }
});

describe('the instructions', () => {
  for (const given of vector.instructions as Obj[]) {
    it(given.name, () => {
      expect(credentialInstructions(given.target, given.roots)).toBe(given.text);
      expect([...given.text].length).toBeLessThanOrEqual(vector.maxInstructions);
    });
  }
});
