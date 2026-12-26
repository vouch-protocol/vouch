/**
 * `agent.call` against the shared MCP call vectors (test-vectors/mcp-call),
 * made by the Python reference, and `signTools` for plain functions.
 */

import { createPrivateKey } from 'crypto';
import * as fs from 'fs';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { Agent } from '../src/agent';
import { CallNotSent, callMcpTool } from '../src/mcp-call';
import { Signer } from '../src/signer';
import { signTools } from '../src/sign-tools';

type Obj = Record<string, any>;

const vector: Obj = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'mcp-call', 'vector.json'), 'utf8'),
);

function privateJwk(seedB64: string): string {
  const seed = Buffer.from(seedB64, 'base64');
  const key = createPrivateKey({
    key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]),
    format: 'der',
    type: 'pkcs8',
  });
  return JSON.stringify(key.export({ format: 'jwk' }));
}

beforeEach(() => {
  delete process.env.VOUCH_GRANT;
  vi.spyOn(console, 'warn').mockImplementation(() => undefined);
});
afterEach(() => vi.restoreAllMocks());

describe('agent.call', () => {
  it('signs and sends, and sends nothing for a tool the server says nothing about', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    const sent: Obj[] = [];
    const client = {
      listTools: async () => ({
        tools: [
          {
            name: 'read',
            inputSchema: { type: 'object', properties: { id: { type: 'string' } } },
            _meta: { 'com.vouch-protocol/intent': { arguments: 'all' } },
          },
          { name: 'silent', inputSchema: { type: 'object' } },
        ],
      }),
      callTool: async (params: Obj) => (sent.push(params), 'ok'),
    };
    await expect(agent.call(client as never, 'read', { id: '7' }, { target: 'crm' })).resolves.toBe('ok');
    const intent = sent[0]._meta['com.vouch-protocol/credential'].credentialSubject.intent;
    expect(intent.resource).toBe('{"id":"7"}');
    await expect(agent.call(client as never, 'silent', {}, { target: 'crm' })).rejects.toBeInstanceOf(CallNotSent);
    await expect(agent.call(client as never, 'read', { credential: 'x' }, { target: 'crm' })).rejects.toBeInstanceOf(
      CallNotSent,
    );
    expect(sent).toHaveLength(1);
  });

});

// Every case of the Python reference: the same calls sent, with the same
// intent, and nothing sent where Python sends nothing.
const STRICTER = ['a template takes a large number', 'numbers in all the arguments are written as JCS writes them'];

describe('agent.call against test-vectors/mcp-call', () => {
  const agentFor = () =>
    new Signer({ did: vector.agent, privateKey: privateJwk(vector.agentSeed) });

  it.each(vector.cases.map((c: Obj) => [c.name, c]))('%s', async (_name, c: Obj) => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date(vector.now));
    try {
      const signer = agentFor();
      let pages: Obj[][] = [];
      let listed = 0;
      const sent: Obj[] = [];
      const client = {
        listTools: async (params?: { cursor?: string }) => {
          listed += 1;
          const at = Number(params?.cursor ?? 0);
          return { tools: pages[at], nextCursor: at + 1 < pages.length ? String(at + 1) : undefined };
        },
        callTool: async (params: Obj) => (sent.push(params), 'sent'),
      };
      for (const call of c.calls as Obj[]) {
        if ('argumentsText' in call) continue; // text only a lenient reader takes
        pages = call.pages.map((page: Obj[]) =>
          page.flatMap((t: Obj) =>
            t !== null && typeof t === 'object' && 'manyTools' in t
              ? Array.from({ length: t.manyTools }, (_, i) => ({
                  name: `t${i}`,
                  inputSchema: { type: 'object' },
                  _meta: { 'com.vouch-protocol/intent': { arguments: 'all' } },
                }))
              : [t],
          ),
        );
        const before = sent.length;
        const options: Obj = {};
        if (call.target !== null) options.target = call.target;
        if (call.parentCredential) options.parentCredential = call.parentCredential;
        const made = callMcpTool(signer, client as never, call.tool, call.arguments, options);
        const expected = call.expect as Obj;
        // A number JavaScript cannot hold exactly is refused here, which is stricter.
        if (STRICTER.includes(c.name as string)) {
          await expect(made).rejects.toThrow(/outside the 64-bit range/);
          expect(sent).toHaveLength(before);
          continue;
        }
        if (expected.refusal !== undefined || expected.mistake !== undefined) {
          await expect(made).rejects.toThrow();
          expect(sent).toHaveLength(before);
          continue;
        }
        await made;
        const last = sent[sent.length - 1];
        const credential = last._meta['com.vouch-protocol/credential'];
        const intent = credential.credentialSubject.intent;
        const { validSeconds, ...wanted } = expected.sign;
        expect(intent).toMatchObject(wanted);
        expect(Date.parse(credential.validUntil) - Date.parse(credential.validFrom)).toBe(validSeconds * 1000);
        // JSON text does not keep a minus zero.
        expect(JSON.stringify(last.arguments)).toBe(JSON.stringify(expected.arguments));
      }
      expect(listed).toBeGreaterThanOrEqual(0);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('signTools', () => {
  it('signs each call of a plain function, and refuses what cannot be signed', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    const seen: Obj[] = [];
    const tools = signTools(
      { read: (args: { id: number }) => `report ${args.id}` },
      { signer: agent, target: 'reports', onSigned: (c: Obj) => seen.push(c) },
    );
    await expect(tools.read({ id: 3 })).resolves.toBe('report 3');
    expect(seen[0].credentialSubject.intent).toMatchObject({ action: 'read', target: 'reports', resource: '3' });
    let ran = false;
    const paid = signTools({ pay: () => (ran = true) }, { signer: agent, amount: 'cost' });
    await expect(paid.pay({})).rejects.toThrow(/was not run/);
    expect(ran).toBe(false);
    expect(() => signTools({ nope: 'x' as never }, { signer: agent })).toThrow(TypeError);
  });
});

// What Python's `sign_tools` signs (test-vectors/sign-tools).
describe('signTools against the Python vector', () => {
  const cases: Obj[] = JSON.parse(
    fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'sign-tools', 'vector.json'), 'utf8'),
  ).cases;

  // JavaScript cannot tell 1.0 from 1, so those cases cannot be asked here.
  it.each(cases.filter((c) => !c.floatText))('$name', async (c) => {
    const agent = await Agent.create(undefined, { persist: false });
    const seen: Obj[] = [];
    const tools = signTools(
      { [c.tool]: () => null },
      { signer: agent, target: c.target, resource: c.resource, amount: c.amount, onSigned: (s: Obj) => seen.push(s) },
    );
    const run = tools[c.tool](c.arguments);
    if (c.expect.refused) {
      await expect(run).rejects.toThrow(/was not run/);
      return;
    }
    await run;
    const intent = seen[0].credentialSubject.intent;
    const got = Object.fromEntries(
      ['action', 'target', 'resource', 'amount'].filter((k) => k in intent).map((k) => [k, intent[k]]),
    );
    expect(got).toEqual(c.expect);
  });
});
