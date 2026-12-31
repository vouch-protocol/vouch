/**
 * Mastra tools signed before they run, driven end to end through a Mastra
 * Agent with the AI SDK's mock model (ai/test), so no model is called.
 */

import { Agent as MastraAgent } from '@mastra/core/agent';
import { createTool } from '@mastra/core/tools';
import { MockLanguageModelV3 } from 'ai/test';
import { z } from 'zod';

import {
  AgentIdentity,
  Guard,
  MemoryReplayStore,
  Signer,
  callResource,
  policyFromObject,
  grantChain,
  signMastraTools,
} from '../src';

const REFUSED = 'Refused by Vouch Protocol, so the tool did not run';

const usage = {
  inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 1, text: 1, reasoning: 0 },
};

/** A model that asks for one tool call, then says "done", keeping what the tool answered. */
function modelCalling(toolName: string, input: Record<string, unknown>) {
  let step = 0;
  const seen: string[] = [];
  const model = new MockLanguageModelV3({
    doGenerate: async (options: { prompt: Array<{ role: string; content: unknown }> }) => {
      step += 1;
      if (step === 1) {
        return {
          content: [{ type: 'tool-call', toolCallId: 'c1', toolName, input: JSON.stringify(input) }],
          finishReason: { unified: 'tool-calls', raw: 'tool_calls' },
          usage,
          warnings: [],
        };
      }
      for (const m of options.prompt) if (m.role === 'tool') seen.push(JSON.stringify(m.content));
      return {
        content: [{ type: 'text', text: 'done' }],
        finishReason: { unified: 'stop', raw: 'stop' },
        usage,
        warnings: [],
      };
    },
  } as never);
  return { model, seen };
}

function readDayTool(ran: string[]) {
  return createTool({
    id: 'readDay',
    description: 'Read one day of a calendar',
    inputSchema: z.object({ user: z.string(), day: z.string() }),
    execute: async ({ user, day }) => {
      ran.push(`${user}/${day}`);
      return `free on ${day}`;
    },
  });
}

function payTool(paid: number[]) {
  return createTool({
    id: 'pay',
    description: 'Pay an invoice',
    inputSchema: z.object({ invoice: z.string(), total: z.number() }),
    execute: async ({ total }) => {
      paid.push(total);
      return 'paid';
    },
  });
}

async function run(tools: Record<string, unknown>, toolName: string, input: Record<string, unknown>) {
  const { model, seen } = modelCalling(toolName, input);
  const agent = new MastraAgent({
    id: 'calendar',
    name: 'calendar',
    instructions: 'Help with the calendar.',
    model: model as never,
    tools: tools as never,
  });
  const result = await agent.generate('Am I free?', { maxSteps: 2 } as never);
  expect(result.text).toBe('done');
  return seen.join(' ');
}

function guardFor(trust: Record<string, unknown>) {
  return new Guard(
    policyFromObject(
      {
        version: 1,
        target: 'calendar',
        trust,
        checks: { revocation: false },
        rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
      },
      { env: {} },
    ),
    { replayStore: new MemoryReplayStore(), log: false },
  );
}

function intentOf(credential: unknown): Record<string, unknown> {
  return (credential as { credentialSubject: { intent: Record<string, unknown> } }).credentialSubject.intent;
}

async function decide(guard: Guard, credential: unknown) {
  const intent = intentOf(credential);
  return guard.check(credential as never, { action: intent.action as string, resource: intent.resource as string });
}

async function grantFor(root: AgentIdentity, agent: AgentIdentity, extra: Record<string, unknown> = {}) {
  return root.sign({
    intent: { action: 'readDay', target: 'calendar', resource: 'calendar:alice', delegatee: agent.did, ...extra } as never,
  });
}

describe('signMastraTools', () => {
  test('identity: a signed call is accepted, a tampered one refused', async () => {
    const me = await AgentIdentity.create(undefined, { persist: false });
    const ran: string[] = [];
    const signed: unknown[] = [];
    const tools = signMastraTools({ readDay: readDayTool(ran) }, { signer: me, onSigned: (c) => signed.push(c) });
    const answers = await run(tools, 'readDay', { user: 'alice', day: 'mon' });
    expect(ran).toEqual(['alice/mon']);
    expect(answers).toContain('free on mon');
    const intent = intentOf(signed[0]);
    expect(intent).toMatchObject({ action: 'readDay', target: 'mastra:tool' });
    expect(intent.resource).toBe(callResource({ user: 'alice', day: 'mon' }));

    const withTarget = signMastraTools({ readDay: readDayTool(ran) }, { signer: me, target: 'calendar', onSigned: (c) => signed.push(c) });
    await run(withTarget, 'readDay', { user: 'alice', day: 'tue' });
    const guard = guardFor({ issuers: [me.did] });
    expect((await decide(guard, signed[1])).allowed).toBe(true);
    const tampered = JSON.parse(JSON.stringify(signed[1]));
    tampered.credentialSubject.intent.resource = 'calendar:mallory/mon';
    expect((await decide(guardFor({ issuers: [me.did] }), tampered)).allowed).toBe(false);
  });

  test('the signed record keeps each Mastra tool a Mastra tool, and the originals stay unsigned', async () => {
    const me = await AgentIdentity.create(undefined, { persist: false });
    const ran: string[] = [];
    const original = readDayTool(ran);
    const out = signMastraTools({ readDay: original }, { signer: me });
    expect(Object.getPrototypeOf(out.readDay)).toBe(Object.getPrototypeOf(original));
    expect((out.readDay as unknown as Record<symbol, unknown>)[Symbol.for('mastra.core.tool.Tool')]).toBe(true);
    expect(out.readDay).not.toBe(original);
    expect(() => signMastraTools(out, { signer: me })).toThrow(/signed already/);
  });

  test('the tool gets its own credential in its context', async () => {
    const me = await AgentIdentity.create(undefined, { persist: false });
    let got: unknown;
    const ping = createTool({
      id: 'ping',
      description: 'Ping',
      inputSchema: z.object({ x: z.string() }),
      execute: async (_input, context) => {
        got = (context as { vouchCredential?: unknown }).vouchCredential;
        return 'pong';
      },
    });
    await run(signMastraTools({ ping }, { signer: me }), 'ping', { x: '1' });
    expect((got as { issuer: string }).issuer).toBe(me.did);
  });

  test('delegation: a helper under a grant chain is accepted', async () => {
    const root = await AgentIdentity.create(undefined, { persist: false });
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const helper = await AgentIdentity.create(undefined, { persist: false });
    const grant = await root.delegate({ action: 'readDay', target: 'calendar', resource: 'calendar:alice', to: agent.did });
    const sub = await agent.delegate({
      action: 'readDay',
      target: 'calendar',
      resource: 'calendar:alice',
      to: helper.did,
      parentCredential: grant,
    });
    const chain = grantChain(grant, sub);
    const ran: string[] = [];
    const signed: unknown[] = [];
    const tools = signMastraTools(
      { readDay: readDayTool(ran) },
      { signer: helper, parentCredential: chain, resource: 'calendar:alice/{day}', onSigned: (c) => signed.push(c) },
    );
    await run(tools, 'readDay', { user: 'alice', day: 'mon' });
    expect(ran).toEqual(['alice/mon']);
    expect(intentOf(signed[0]).target).toBe('calendar');
    expect((await decide(guardFor({ roots: [root.did] }), signed[0])).allowed).toBe(true);
  });

  test('attenuation: outside the grant is refused to the model and the tool does not run', async () => {
    const root = await AgentIdentity.create(undefined, { persist: false });
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const ran: string[] = [];
    const tools = signMastraTools(
      { readDay: readDayTool(ran) },
      { signer: agent, parentCredential: await grantFor(root, agent), resource: 'calendar:{user}/{day}' },
    );
    const answers = await run(tools, 'readDay', { user: 'bob', day: 'mon' });
    expect(ran).toEqual([]);
    expect(answers).toContain(REFUSED);
  });

  test('attenuation: over the amount is refused', async () => {
    const root = await AgentIdentity.create(undefined, { persist: false });
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const grant = await root.sign({
      intent: { action: 'pay', target: 'bank', resource: 'invoices', delegatee: agent.did, policy: { maxSpend: 100 } } as never,
    });
    const paid: number[] = [];
    const tools = signMastraTools(
      { pay: payTool(paid) },
      { signer: agent, parentCredential: grant, resource: 'invoices/{invoice}', amount: 'total' },
    );
    expect(await run(tools, 'pay', { invoice: '1', total: 60 })).not.toContain(REFUSED);
    expect(await run(tools, 'pay', { invoice: '2', total: 101 })).toContain(REFUSED);
    const uncapped = signMastraTools({ pay: payTool(paid) }, { signer: agent, parentCredential: grant, resource: 'invoices/{invoice}' });
    expect(await run(uncapped, 'pay', { invoice: '3', total: 1 })).toMatch(/maxSpend/);
    expect(paid).toEqual([60]);
  });

  test('attenuation: an expired grant is refused', async () => {
    const root = await AgentIdentity.create(undefined, { persist: false });
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const past = new Date(Date.now() - 20 * 60 * 1000);
    const grant = await root.sign({
      intent: { action: 'readDay', target: 'calendar', resource: 'calendar:alice', delegatee: agent.did } as never,
      validFrom: past,
      validSeconds: 600,
    } as never);
    const ran: string[] = [];
    const tools = signMastraTools(
      { readDay: readDayTool(ran) },
      { signer: agent, parentCredential: grant, resource: 'calendar:{user}/{day}' },
    );
    const answers = await run(tools, 'readDay', { user: 'alice', day: 'mon' });
    expect(ran).toEqual([]);
    expect(answers).toContain(REFUSED);
    expect(answers).toMatch(/expired/);
  });

  test('bad arguments are refused up front', async () => {
    const me = await AgentIdentity.create(undefined, { persist: false });
    expect(() => signMastraTools([] as never, { signer: me })).toThrow(TypeError);
    expect(() => signMastraTools({ a: readDayTool([]) }, {} as never)).toThrow(/needs a signer/);
  });
});

describe('what the signer gives back', () => {
  test("a credential for another call, or one given before, is refused and the tool does not run", async () => {
    const me = await AgentIdentity.create(undefined, { persist: false });
    let kept: unknown;
    const keeps = { did: me.did, sign: async (request: never) => (kept ??= await me.sign(request)) } as never;
    const ran: string[] = [];
    const tools = signMastraTools({ readDay: readDayTool(ran) }, { signer: keeps });
    type Execute = { execute: (i: unknown, o: unknown) => Promise<unknown> };
    const run = async (made: Record<string, unknown>, input: Record<string, unknown>) =>
      String(await (made.readDay as unknown as Execute).execute(input, {}));
    await run(tools, { user: 'alice', day: 'mon' });
    expect(await run(tools, { user: 'alice', day: 'mon' })).toContain(`${REFUSED}: readDay was not run`);
    expect(await run(tools, { user: 'alice', day: 'mon' })).toContain('a credential it gave before');
    expect(await run(tools, { user: 'bob', day: 'tue' })).toContain('a credential for another call');
    const nothing = signMastraTools({ readDay: readDayTool(ran) }, { signer: { sign: async () => undefined } as never });
    expect(await run(nothing, { user: 'a', day: 'b' })).toContain('the signer gave back no credential');
    expect(ran).toEqual(['alice/mon']);
  });

  test('a credential its own key did not sign, or one that leaves the grant out, is refused', async () => {
    const me = await AgentIdentity.create(undefined, { persist: false });
    const root = await AgentIdentity.create(undefined, { persist: false });
    const grant = await root.delegate({ action: 'readDay', target: 'calendar', resource: 'calendar:alice', to: me.did });
    type Execute = { execute: (i: unknown, o: unknown) => Promise<unknown> };
    const run = async (made: Record<string, unknown>) =>
      String(await (made.readDay as unknown as Execute).execute({ user: 'alice', day: 'mon' }, {}));
    const ran: string[] = [];
    const zeros = Signer.fromBackend(me.did, await me.signer.getPublicKeyMultikey(), () => new Uint8Array(64));
    expect(await run(signMastraTools({ readDay: readDayTool(ran) }, { signer: zeros }))).toContain(
      'the signer gave back a credential it did not sign',
    );
    const drops = {
      did: me.did,
      sign: async ({ parentCredential: _, ...rest }: Record<string, unknown>) => me.signer.sign(rest as never),
    } as never;
    const tools = signMastraTools(
      { readDay: readDayTool(ran) },
      { signer: drops, parentCredential: grant, resource: 'calendar:{user}/{day}' },
    );
    expect(await run(tools)).toContain('the signer gave back a credential for another call');
    expect(ran).toEqual([]);
    const honest = signMastraTools({ readDay: readDayTool(ran) }, { signer: me, parentCredential: grant, resource: 'calendar:{user}/{day}' });
    await run(honest);
    expect(ran).toEqual(['alice/mon']);
  });
});
