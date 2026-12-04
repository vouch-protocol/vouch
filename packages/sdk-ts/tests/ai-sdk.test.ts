/**
 * Vercel AI SDK tools signed before they run, driven end to end through
 * generateText with the SDK's own mock model (ai/test).
 */

import { generateText, jsonSchema, stepCountIs, tool } from 'ai';
import { MockLanguageModelV3 } from 'ai/test';

import {
  Agent,
  AiSdkSigningRefused,
  Guard,
  MemoryReplayStore,
  callResource,
  policyFromObject,
  signAiSdkTools,
} from '../src';

const usage = {
  inputTokens: { total: 1, noCache: 1, cacheRead: 0, cacheWrite: 0 },
  outputTokens: { total: 1, text: 1, reasoning: 0 },
};

/** A model that asks for one tool call, then answers with the tool's result. */
function modelCalling(toolName: string, input: Record<string, unknown>) {
  let step = 0;
  const seen: unknown[] = [];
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
      const toolMessage = options.prompt.find((m) => m.role === 'tool');
      seen.push(toolMessage?.content);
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

const schema = jsonSchema<{ user: string; day: string }>({
  type: 'object',
  properties: { user: { type: 'string' }, day: { type: 'string' } },
  required: ['user', 'day'],
});

function readDayTool(ran: string[]) {
  return tool({
    description: 'Read one day of a calendar',
    inputSchema: schema,
    execute: async ({ user, day }: { user: string; day: string }) => {
      ran.push(`${user}/${day}`);
      return `free on ${day}`;
    },
  });
}

async function people() {
  const root = await Agent.create(undefined, { persist: false });
  const agent = await Agent.create(undefined, { persist: false });
  const grant = await root.delegate({
    action: 'readDay',
    target: 'calendar',
    resource: 'calendar:alice',
    to: agent.did,
  });
  return { root, agent, grant };
}

describe('signAiSdkTools', () => {
  test('a call is signed before it runs, and a guard accepts it', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    const ran: string[] = [];
    const signed: Array<Record<string, unknown>> = [];
    const tools = signAiSdkTools(
      { readDay: readDayTool(ran) },
      { signer: agent, target: 'calendar', onSigned: (c) => signed.push(c as unknown as Record<string, unknown>) },
    );
    const { model } = modelCalling('readDay', { user: 'alice', day: 'mon' });
    const result = await generateText({ model, tools, prompt: 'Am I free?', stopWhen: stepCountIs(2) });
    expect(result.text).toBe('done');
    expect(ran).toEqual(['alice/mon']);
    const intent = (signed[0].credentialSubject as { intent: Record<string, unknown> }).intent;
    expect(intent).toMatchObject({ action: 'readDay', target: 'calendar' });
    expect(intent.resource).toBe(callResource({ user: 'alice', day: 'mon' }));

    const guard = new Guard(
      policyFromObject(
        { version: 1, target: 'calendar', trust: { issuers: [agent.did] }, checks: { revocation: false }, rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }] },
        { env: {} },
      ),
      { replayStore: new MemoryReplayStore(), log: false },
    );
    const decision = await guard.check(signed[0], { action: 'readDay', resource: callResource({ user: 'alice', day: 'mon' }) });
    expect(decision.allowed).toBe(true);
  });

  test('the tool gets its own credential in the call options', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    let got: unknown;
    const tools = signAiSdkTools(
      {
        ping: tool({
          inputSchema: jsonSchema<{ x: string }>({ type: 'object', properties: { x: { type: 'string' } } }),
          execute: async (_input: { x: string }, options: unknown) => {
            got = (options as { vouchCredential?: unknown }).vouchCredential;
            return 'pong';
          },
        }),
      },
      { signer: agent },
    );
    const { model } = modelCalling('ping', { x: '1' });
    await generateText({ model, tools, prompt: 'p', stopWhen: stepCountIs(2) });
    expect((got as { issuer: string }).issuer).toBe(agent.did);
  });

  test('under a grant, a call inside it runs and one outside is refused to the model', async () => {
    const { agent, grant } = await people();
    const ran: string[] = [];
    const tools = signAiSdkTools(
      { readDay: readDayTool(ran) },
      { signer: agent, parent: grant, resource: 'calendar:{user}/{day}' },
    );
    const inside = modelCalling('readDay', { user: 'alice', day: 'mon' });
    await generateText({ model: inside.model, tools, prompt: 'p', stopWhen: stepCountIs(2) });
    const outside = modelCalling('readDay', { user: 'bob', day: 'mon' });
    const result = await generateText({ model: outside.model, tools, prompt: 'p', stopWhen: stepCountIs(2) });
    expect(result.text).toBe('done');
    expect(ran).toEqual(['alice/mon']);
    expect(JSON.stringify(outside.seen)).toContain('Refused by Vouch Protocol, so the tool did not run');
  });

  test("onRefused: 'throw' throws and the tool does not run", async () => {
    const { agent, grant } = await people();
    const ran: string[] = [];
    const tools = signAiSdkTools(
      { readDay: readDayTool(ran) },
      { signer: agent, parent: grant, resource: 'calendar:{user}/{day}', onRefused: 'throw' },
    );
    await expect(
      (tools.readDay as unknown as { execute: (i: unknown, o: unknown) => Promise<unknown> }).execute(
        { user: 'bob', day: 'mon' },
        { toolCallId: 'c', messages: [] },
      ),
    ).rejects.toBeInstanceOf(AiSdkSigningRefused);
    expect(ran).toEqual([]);
  });

  test('a template naming a missing field is refused, never run unsigned', async () => {
    const { agent, grant } = await people();
    const ran: string[] = [];
    const tools = signAiSdkTools({ readDay: readDayTool(ran) }, { signer: agent, parent: grant, resource: 'calendar:{who}' });
    const out = await (tools.readDay as unknown as { execute: (i: unknown, o: unknown) => Promise<unknown> }).execute(
      { user: 'alice', day: 'mon' },
      {},
    );
    expect(String(out)).toMatch(/names \{who\}/);
    expect(ran).toEqual([]);
  });

  test('a signer that fails means the tool does not run', async () => {
    const ran: string[] = [];
    const broken = { sign: async () => { throw new Error('key store offline'); } };
    const tools = signAiSdkTools({ readDay: readDayTool(ran) }, { signer: broken as never });
    const out = await (tools.readDay as unknown as { execute: (i: unknown, o: unknown) => Promise<unknown> }).execute(
      { user: 'alice', day: 'mon' },
      {},
    );
    expect(String(out)).toContain('key store offline');
    expect(ran).toEqual([]);
  });

  test('amounts: carried, required under maxSpend, capped', async () => {
    const root = await Agent.create(undefined, { persist: false });
    const agent = await Agent.create(undefined, { persist: false });
    const grant = await root.sign({
      intent: { action: 'pay', target: 'bank', resource: 'invoices', delegatee: agent.did, policy: { maxSpend: 100 } } as never,
    });
    const paid: number[] = [];
    const pay = tool({
      inputSchema: jsonSchema<{ id: string; total: number }>({ type: 'object', properties: { id: { type: 'string' }, total: { type: 'number' } } }),
      execute: async ({ total }: { id: string; total: number }) => {
        paid.push(total);
        return 'paid';
      },
    });
    const call = (t: Record<string, unknown>, input: unknown) =>
      (t.pay as { execute: (i: unknown, o: unknown) => Promise<unknown> }).execute(input, {});
    const seen: Array<Record<string, unknown>> = [];
    const capped = signAiSdkTools(
      { pay },
      { signer: agent, parent: grant, resource: 'invoices/{id}', amount: 'total', onSigned: (c) => seen.push(c as never) },
    );
    expect(await call(capped, { id: '1', total: 60 })).toBe('paid');
    expect(((seen[0].credentialSubject as { intent: Record<string, unknown> }).intent).amount).toBe(60);
    expect(String(await call(capped, { id: '2', total: 101 }))).toMatch(/^Refused by Vouch Protocol/);
    expect(String(await call(capped, { id: '3', total: -1 }))).toMatch(/finite number/);
    expect(String(await call(capped, { id: '4', total: '60' }))).toMatch(/finite number/);
    const noAmount = signAiSdkTools({ pay }, { signer: agent, parent: grant, resource: 'invoices/{id}' });
    expect(String(await call(noAmount, { id: '5', total: 1 }))).toMatch(/maxSpend/);
    expect(paid).toEqual([60]);
  });

  test('bad arguments are refused up front', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    expect(() => signAiSdkTools([] as never, { signer: agent })).toThrow(TypeError);
    expect(() => signAiSdkTools({ a: readDayTool([]) }, {} as never)).toThrow(/needs a signer/);
    expect(() => signAiSdkTools({ a: 5 } as never, { signer: agent })).toThrow(/not a tool object/);
    expect(() => signAiSdkTools({ a: readDayTool([]) }, { signer: agent, onRefused: 'ignore' as never })).toThrow(/onRefused/);
    const once = signAiSdkTools({ a: readDayTool([]) }, { signer: agent });
    expect(() => signAiSdkTools(once, { signer: agent })).toThrow(/signed already/);
  });

  test('a tool without execute passes through untouched', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    const clientSide = tool({ inputSchema: schema });
    const out = signAiSdkTools({ clientSide }, { signer: agent });
    expect(out.clientSide).toBe(clientSide);
  });
});
