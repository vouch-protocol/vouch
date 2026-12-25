/**
 * The shared cases of test-vectors/resource-template, and a handler guarded
 * with a template.
 */

import * as fs from 'fs';
import * as path from 'path';
import { describe, expect, it } from 'vitest';

import { Agent, Guard, MemoryReplayStore, requireGuard, type VouchCredential } from '../src/index';
import { checkResource, fillTemplate, TemplateError } from '../src/template';

interface Case {
  name: string;
  template: string;
  arguments: Record<string, unknown>;
  text: string | null;
  plainNumberText?: string | null;
}
const vector = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'resource-template', 'vector.json'), 'utf8'),
) as { cases: Case[]; badTemplates: string[] };

describe('resource-template vector', () => {
  for (const c of vector.cases) {
    it(c.name, () => {
      checkResource(c.template, 'tool');
      // JavaScript has one number type: it reads as a plain number reader.
      const text = 'plainNumberText' in c ? c.plainNumberText : c.text;
      if (text === null) expect(() => fillTemplate(c.template, c.arguments)).toThrow(TemplateError);
      else expect(fillTemplate(c.template, c.arguments)).toBe(text);
    });
  }

  it('refuses a template with other braces', () => {
    for (const bad of vector.badTemplates) expect(() => checkResource(bad, 'tool')).toThrow(/fields only|between the fields/);
  });

  it('refuses a value JSON cannot hold', () => {
    for (const value of [NaN, Infinity, [NaN]]) expect(() => fillTemplate('{path}', { path: value })).toThrow();
  });
});

it('a guarded handler acts on what its template says', async () => {
  const agent = await Agent.create(undefined, { persist: false });
  const guard = new Guard(
    {
      version: 1,
      target: 'files',
      trust: { issuers: [agent.did] },
      checks: { revocation: false },
      rules: [{ did: agent.did, allow: [{ action: 'read', resource: 'reports/**' }] }],
    },
    { replayStore: new MemoryReplayStore() },
  );
  const read = requireGuard(guard, async ({ file }: { file: string | null }) => `read ${file}`, {
    action: 'read',
    resource: 'reports/{file}',
  });
  const signed = (resource: string): Promise<VouchCredential> => agent.sign({ action: 'read', target: 'files', resource });

  expect(await read({ file: 'q3', credential: await signed('reports/q3') })).toBe('read q3');
  await expect(read({ file: 'q4', credential: await signed('reports/q3') })).rejects.toThrow('does not match');
  await expect(read({ file: '../pay', credential: await signed('reports/../pay') })).rejects.toThrow('does not fit the resource template');
  await expect(read({ file: null, credential: await signed('reports/null') })).rejects.toThrow('does not fit the resource template');
  await expect(read({ file: '/etc/passwd', credential: await signed('reports//etc/passwd') })).rejects.toThrow('does not fit the resource template');
  for (const bad of ['', '{file', 5]) {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    expect(() => requireGuard(guard, async () => 1, { resource: bad as any })).toThrow('resource');
  }
});

it('a guarded handler says what to fix for an amount past 64 bits', async () => {
  const agent = await Agent.create(undefined, { persist: false });
  const guard = new Guard(
    {
      version: 1,
      target: 'bank',
      trust: { issuers: [agent.did] },
      checks: { revocation: false },
      rules: [{ did: agent.did, allow: [{ action: 'pay', resource: '**' }] }],
    },
    { replayStore: new MemoryReplayStore() },
  );
  const pay = requireGuard(guard, async ({ amount }: { amount: bigint }) => `paid ${amount}`, { action: 'pay' });
  const credential = await agent.sign({ action: 'pay', target: 'bank', resource: '{"amount":100000000000000000001}' });
  const refused = pay({ amount: BigInt('100000000000000000007'), credential });
  await expect(refused).rejects.toThrow(
    'arguments cannot be canonicalized: an argument holds a whole number outside the 64-bit range, which has no exact JSON reading: write it as text',
  );
  await expect(refused).rejects.toThrow(/^(?!.*100000000000000000007)/);
});
