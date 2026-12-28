/**
 * Vercel AI SDK tools signed before they run, driven end to end through
 * generateText with the SDK's own mock model (ai/test).
 */

import { generateText, jsonSchema, stepCountIs, tool } from 'ai';
import { MockLanguageModelV3 } from 'ai/test';

import {
  AgentIdentity,
  AiSdkSigningRefused,
  Guard,
  MemoryReplayStore,
  callResource,
  Signer,
  generateIdentity,
  policyFromObject,
  sign,
  signAiSdkTools,
} from '../src';
import { Under, sameValue } from '../src/operator-grant';
import { withRealDefaults } from './pq-defaults-helper';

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
  const root = await AgentIdentity.create(undefined, { persist: false });
  const agent = await AgentIdentity.create(undefined, { persist: false });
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
    const agent = await AgentIdentity.create(undefined, { persist: false });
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
    const agent = await AgentIdentity.create(undefined, { persist: false });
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
      { signer: agent, parentCredential: grant, resource: 'calendar:{user}/{day}' },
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
      { signer: agent, parentCredential: grant, resource: 'calendar:{user}/{day}', onRefused: 'throw' },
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
    const tools = signAiSdkTools({ readDay: readDayTool(ran) }, { signer: agent, parentCredential: grant, resource: 'calendar:{who}' });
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
    const root = await AgentIdentity.create(undefined, { persist: false });
    const agent = await AgentIdentity.create(undefined, { persist: false });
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
      { signer: agent, parentCredential: grant, resource: 'invoices/{id}', amount: 'total', onSigned: (c) => seen.push(c as never) },
    );
    expect(await call(capped, { id: '1', total: 60 })).toBe('paid');
    expect(((seen[0].credentialSubject as { intent: Record<string, unknown> }).intent).amount).toBe(60);
    expect(String(await call(capped, { id: '2', total: 101 }))).toMatch(/^Refused by Vouch Protocol/);
    expect(String(await call(capped, { id: '3', total: -1 }))).toMatch(/finite number/);
    expect(String(await call(capped, { id: '4', total: '60' }))).toMatch(/finite number/);
    const noAmount = signAiSdkTools({ pay }, { signer: agent, parentCredential: grant, resource: 'invoices/{id}' });
    expect(String(await call(noAmount, { id: '5', total: 1 }))).toMatch(/maxSpend/);
    expect(paid).toEqual([60]);
  });

  test('bad arguments are refused up front', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    expect(() => signAiSdkTools([] as never, { signer: agent })).toThrow(TypeError);
    expect(() => signAiSdkTools({ a: readDayTool([]) }, {} as never)).toThrow(/needs a signer/);
    expect(() => signAiSdkTools({ a: 5 } as never, { signer: agent })).toThrow(/not a tool object/);
    expect(() => signAiSdkTools({ a: readDayTool([]) }, { signer: agent, onRefused: 'ignore' as never })).toThrow(/onRefused/);
    const once = signAiSdkTools({ a: readDayTool([]) }, { signer: agent });
    expect(() => signAiSdkTools(once, { signer: agent })).toThrow(/signed already/);
  });

  test('a tool without execute passes through untouched', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const clientSide = tool({ inputSchema: schema });
    const out = signAiSdkTools({ clientSide }, { signer: agent });
    expect(out.clientSide).toBe(clientSide);
  });
});

describe('what the signer gives back', () => {
  type Execute = { execute: (i: unknown, o: unknown) => Promise<unknown> };
  type Credential = Record<string, unknown>;
  const call = { user: 'alice', day: 'mon' };
  const run = (tools: Record<string, unknown>, input: unknown = call) =>
    (tools.readDay as unknown as Execute).execute(input, {});

  /** A signer that hands back what `give` makes of the request, never the credential it signs. */
  function giving(agent: AgentIdentity, give: (request: Record<string, unknown>) => Promise<unknown>) {
    return { did: agent.did, sign: async (request: Record<string, unknown>) => give(request) } as never;
  }

  /** A tool that keeps the credential it runs with, read a little after it starts. */
  function keeping(ran: string[], got: Credential[]) {
    return tool({
      description: 'Read one day of a calendar',
      inputSchema: schema,
      execute: async ({ user, day }: { user: string; day: string }, options: unknown) => {
        await new Promise((r) => setTimeout(r, 40));
        got.push((options as { vouchCredential: Credential }).vouchCredential);
        ran.push(`${user}/${day}`);
        return `free on ${day}`;
      },
    });
  }

  const resourceOf = (c: Credential) => ((c.credentialSubject as Credential).intent as Credential).resource;

  /** What each kind of signer gives back, and what the refusal says. */
  async function kinds(agent: AgentIdentity) {
    const other = await AgentIdentity.create(undefined, { persist: false });
    const earlier = await agent.sign({ intent: { action: 'readDay', target: 'ai-sdk:tool', resource: 'other-day' } });
    const own = (request: Record<string, unknown>, extra: Record<string, unknown> = {}) =>
      agent.signer.sign({ ...(request as never), ...extra }) as unknown as Promise<Credential>;
    const changed = (change: (c: Credential) => Credential) =>
      giving(agent, async (request) => change(await own(request)));
    const hour = 3_600_000;
    return {
      null: [giving(agent, async () => null), 'the signer gave back no credential'],
      'a dict with a fake proof': [
        giving(agent, async () => ({ issuer: agent.did, credentialSubject: { id: agent.did }, proof: {} })),
        'the signer gave back no credential',
      ],
      'no id': [changed(({ id: _, ...rest }) => rest), 'the signer gave back no credential'],
      'a number for an id': [changed((c) => ({ ...c, id: 7 })), 'the signer gave back no credential'],
      'a list for an id': [changed((c) => ({ ...c, id: [c.id] })), 'the signer gave back no credential'],
      'an object for an id': [changed((c) => ({ ...c, id: { id: c.id } })), 'the signer gave back no credential'],
      'an empty id': [changed((c) => ({ ...c, id: '' })), 'the signer gave back no credential'],
      'an issuer that is an object': [changed((c) => ({ ...c, issuer: {} })), 'the signer gave back no credential'],
      'an issuer that is a list': [changed((c) => ({ ...c, issuer: [] })), 'the signer gave back no credential'],
      'an issuer with an id': [changed((c) => ({ ...c, issuer: { id: c.issuer } })), 'the signer gave back no credential'],
      "an earlier call's credential": [giving(agent, async () => earlier), 'the signer gave back a credential for another call'],
      'a credential for other arguments': [
        giving(agent, async (request) =>
          agent.sign({ intent: { ...(request.intent as Record<string, unknown>), resource: 'elsewhere' } as never }),
        ),
        'the signer gave back a credential for another call',
      ],
      'the intent it was handed, rewritten': [
        giving(agent, async (request) => {
          (request.intent as Credential).resource = 'elsewhere';
          return own(request);
        }),
        'the signer gave back a credential for another call',
      ],
      "another signer's credential": [
        giving(agent, async (request) => other.signer.sign(request as never)),
        'the signer gave back a credential it did not sign',
      ],
      'another issuer, with a made-up proof': [
        changed((c) => ({ ...c, issuer: other.did, proof: { ...(c.proof as Credential), proofValue: 'zNotASignature' } })),
        'the signer gave back a credential it did not sign',
      ],
      'its own issuer, with a made-up proof': [
        changed((c) => ({ ...c, proof: { ...(c.proof as Credential), proofValue: 'zNotASignature' } })),
        'the signer gave back a credential it did not sign',
      ],
      "its own issuer, with another credential's signature": [
        changed((c) => ({ ...c, proof: (earlier as unknown as Credential).proof })),
        'the signer gave back a credential it did not sign',
      ],
      'a credential that ran out': [
        giving(agent, async (request) => own(request, { validFrom: new Date(Date.now() - hour), validSeconds: 60 })),
        'the signer gave back a credential that is not valid now',
      ],
      'a credential that starts later': [
        giving(agent, async (request) => own(request, { validFrom: new Date(Date.now() + hour) })),
        'the signer gave back a credential that is not valid now',
      ],
      'no validity window': [changed(({ validUntil: _, ...rest }) => rest), 'the signer gave back no credential'],
    } as Record<string, [never, string]>;
  }

  test('each one refuses, to the model and by throwing, and the tool never runs', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    for (const [kind, [signer, words]] of Object.entries(await kinds(agent))) {
      const ran: string[] = [];
      const answer = signAiSdkTools({ readDay: readDayTool(ran) }, { signer });
      const said = String(await run(answer));
      expect(said, kind).toMatch(/^Refused by Vouch Protocol, so the tool did not run: readDay was not run: /);
      expect(said, kind).toContain(words);
      const thrown = signAiSdkTools({ readDay: readDayTool(ran) }, { signer, onRefused: 'throw' });
      await expect(run(thrown), kind).rejects.toThrow(AiSdkSigningRefused);
      expect(ran, kind).toEqual([]);
    }
  });

  test('a backend that signs with zeros is refused', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const zeros = Signer.fromBackend(agent.did, await agent.signer.getPublicKeyMultikey(), () => new Uint8Array(64));
    const ran: string[] = [];
    const said = String(await run(signAiSdkTools({ readDay: readDayTool(ran) }, { signer: zeros })));
    expect(said).toContain('the signer gave back a credential it did not sign');
    expect(ran).toEqual([]);
    await expect(new Under().sign(zeros, { intent: { action: 'read', target: 't', resource: 'r' } })).rejects.toThrow(
      'the signer gave back a credential it did not sign',
    );
  });

  test('under a grant, a signer that leaves the grant out is refused, inside the grant or outside it', async () => {
    const { agent, grant } = await people();
    for (const user of ['alice', 'bob']) {
      const drops = giving(agent, async (request) => {
        const { parentCredential: _, ...rest } = request;
        return agent.signer.sign(rest as never);
      });
      const ran: string[] = [];
      const tools = signAiSdkTools(
        { readDay: readDayTool(ran) },
        { signer: drops, parentCredential: grant, resource: 'calendar:{user}/{day}' },
      );
      expect(String(await run(tools, { user, day: 'mon' })), user).toContain(
        'the signer gave back a credential for another call',
      );
      expect(ran, user).toEqual([]);
    }
  });

  test('the same credential twice: the first call runs, the second is refused', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    let kept: unknown;
    const keeps = giving(agent, async (request) => (kept ??= await agent.sign(request as never)));
    const ran: string[] = [];
    const seen: unknown[] = [];
    const tools = signAiSdkTools({ readDay: readDayTool(ran) }, { signer: keeps, onSigned: (c) => seen.push(c) });
    expect(await run(tools)).toBe('free on mon');
    const again = String(await run(tools));
    expect(again).toContain('the signer gave back a credential it gave before');
    const other = String(await run(tools, { user: 'alice', day: 'tue' }));
    expect(other).toContain('the signer gave back a credential for another call');
    expect(ran).toEqual(['alice/mon']);
    expect(seen).toEqual([kept]);
  });

  test('two calls at once through a signer that reuses one object: each tool gets its own credential', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const shared: Credential = {};
    const reuses = giving(agent, async (request) => {
      const made = (await agent.signer.sign(request as never)) as unknown as Credential;
      // Bob's call fills the object in a little later, once Alice's tool is running.
      if (resourceOf(made) === 'calendar:bob/tue') await new Promise((r) => setTimeout(r, 15));
      for (const name of Object.keys(shared)) delete shared[name];
      Object.assign(shared, made);
      return shared;
    });
    const ran: string[] = [];
    const got: Credential[] = [];
    const seen: Credential[] = [];
    const tools = signAiSdkTools(
      { readDay: keeping(ran, got) },
      { signer: reuses, resource: 'calendar:{user}/{day}', onSigned: (c) => seen.push(c as never) },
    );
    await Promise.all([run(tools, { user: 'alice', day: 'mon' }), run(tools, { user: 'bob', day: 'tue' })]);
    expect(ran.sort()).toEqual(['alice/mon', 'bob/tue']);
    for (const credential of got) {
      expect(Object.isFrozen(credential)).toBe(true);
      expect(seen).toContain(credential);
    }
    expect(got.map(resourceOf).sort()).toEqual(['calendar:alice/mon', 'calendar:bob/tue']);
  });

  test('what the signer changes later, or reads differently, never reaches the tool', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const other = await agent.signer.sign({ intent: { action: 'readDay', target: 'ai-sdk:tool', resource: 'elsewhere' } });
    const otherSubject = (other as unknown as Credential).credentialSubject;
    const changes: Record<string, (made: Credential) => unknown> = {
      'a change one tick later': (made) => {
        setTimeout(() => {
          made.credentialSubject = otherSubject;
          made.id = 'urn:uuid:changed';
        }, 0);
        return made;
      },
      'a getter that answers differently later': (made) => {
        let reads = 0;
        const subject = made.credentialSubject;
        Object.defineProperty(made, 'credentialSubject', { enumerable: true, get: () => (reads++ ? otherSubject : subject) });
        return made;
      },
      'a Proxy that switches once read': (made) => {
        let read = false;
        return new Proxy(made, {
          get: (target, name) => {
            if (name === 'proof') read = true;
            return read && name === 'credentialSubject' ? otherSubject : target[name as string];
          },
        });
      },
      'a then that turns up once the credential is read, and hands over another one': (made) => {
        let read = false;
        const subject = made.credentialSubject;
        Object.defineProperty(made, 'credentialSubject', {
          enumerable: true,
          get: () => {
            read = true;
            return subject;
          },
        });
        Object.defineProperty(made, 'then', {
          get: () => (read ? (resolve: (v: unknown) => void) => resolve(other) : undefined),
        });
        return made;
      },
    };
    for (const [kind, change] of Object.entries(changes)) {
      const signer = giving(agent, async (request) => change((await agent.signer.sign(request as never)) as never));
      const ran: string[] = [];
      const got: Credential[] = [];
      const tools = signAiSdkTools({ readDay: keeping(ran, got) }, { signer, resource: '{user}/{day}' });
      expect(await run(tools), kind).toBe('free on mon');
      expect(got.length, kind).toBe(1);
      expect(resourceOf(got[0]), kind).toBe('alice/mon');
      expect(got[0].id, kind).not.toBe('urn:uuid:changed');
      expect(Object.getOwnPropertyDescriptor(got[0], 'credentialSubject')?.get, kind).toBeUndefined();
      expect('then' in got[0], kind).toBe(false);
      expect(Object.isFrozen(got[0]), kind).toBe(true);
    }
  });

  test('an AgentIdentity, an adapter around one, and a proof set each run, with one count per credential', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    // An identity made with its ML-DSA key, as a new identity is by default.
    const pq = await withRealDefaults(() => AgentIdentity.create(undefined, { persist: false }));
    const signers = {
      agent,
      'an adapter that calls AgentIdentity.sign': giving(agent, async (request) => agent.sign(request as never)),
      'a proof set': { did: pq.did, signer: pq.signer, sign: (o: never) => pq.signer.signPostQuantum(o) },
      'a proof set, the key read from the DID': giving(pq, async (request) => pq.signer.signPostQuantum(request as never)),
    } as Record<string, never>;
    for (const [kind, signer] of Object.entries(signers)) {
      const ran: string[] = [];
      const got: Credential[] = [];
      const tools = signAiSdkTools({ readDay: keeping(ran, got) }, { signer });
      expect(await run(tools), kind).toBe('free on mon');
      expect(await run(tools), kind).toBe('free on mon');
      expect(got[0].id, kind).not.toBe(got[1].id);
    }
  });

  test('the list of credentials given is one for the whole process, kept until each runs out', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const list = (globalThis as unknown as Record<symbol, { most: number; floor?: bigint; ids: Map<string, unknown> }>)[
      Symbol.for('vouch-protocol.credentials-signers-gave.v1')
    ];
    const ran: string[] = [];
    const got: Credential[] = [];
    await run(signAiSdkTools({ readDay: keeping(ran, got) }, { signer: agent }));
    expect(list.ids.has(got[0].id as string)).toBe(true);

    // More credentials still valid than the list keeps: the ones that start
    // first go, and none of them passes again.
    const { most, floor } = list;
    const kept = [...list.ids];
    list.ids.clear();
    list.most = 3;
    try {
      const made: Credential[] = [];
      for (let ago = 50; ago > 0; ago -= 10) {
        made.push(
          (await agent.signer.sign({
            intent: { action: 'readDay', target: 'ai-sdk:tool', resource: 'alice/mon' },
            validFrom: new Date(Date.now() - ago * 1000),
          })) as unknown as Credential,
        );
      }
      let next = 0;
      const hands = giving(agent, async () => made[next++]);
      const tools = signAiSdkTools({ readDay: readDayTool(ran) }, { signer: hands, resource: '{user}/{day}' });
      for (let i = 0; i < made.length; i += 1) expect(await run(tools)).toBe('free on mon');
      for (const again of made) {
        next = made.indexOf(again);
        expect(String(await run(tools))).toMatch(/gave it before|it gave before/);
      }
      expect(String(await run(signAiSdkTools({ readDay: readDayTool(ran) }, { signer: agent })))).toBe('free on mon');
    } finally {
      list.most = most;
      list.floor = floor;
      list.ids.clear();
      for (const [id, entry] of kept) list.ids.set(id, entry);
    }
  });

  test('a real credential still runs, under a grant too, with a new credential each call', async () => {
    const { agent, grant } = await people();
    const ran: string[] = [];
    const seen: Array<Record<string, unknown>> = [];
    const tools = signAiSdkTools(
      { readDay: readDayTool(ran) },
      { signer: agent, parentCredential: grant, resource: 'calendar:{user}/{day}', onSigned: (c) => seen.push(c as never) },
    );
    expect(await run(tools)).toBe('free on mon');
    expect(await run(tools)).toBe('free on mon');
    expect(ran).toEqual(['alice/mon', 'alice/mon']);
    expect(seen.length).toBe(2);
    expect(seen[0].id).not.toBe(seen[1].id);
  });

  test('one credential never runs two calls that overlap, whatever the signer keeps', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const around = {
      'a plain signer': (opts: never) => agent.signer.sign(opts),
      'an AgentIdentity': (opts: never) => agent.sign(opts),
    };
    for (const [kind, inner] of Object.entries(around)) {
      // Gives back the very credential it made for an intent each time that
      // intent comes again. The first call waits inside it until the second has run.
      const kept = new Map<string, Promise<unknown>>();
      let release!: () => void;
      const gate = new Promise<void>((r) => (release = r));
      let calls = 0;
      const keeps = giving(agent, async (request) => {
        const key = JSON.stringify(request.intent);
        calls += 1;
        if (calls === 1) await gate;
        if (!kept.has(key)) kept.set(key, inner(request as never));
        return kept.get(key);
      });
      const ran: string[] = [];
      const ids: unknown[] = [];
      const tools = signAiSdkTools(
        {
          readDay: tool({
            inputSchema: schema,
            execute: async ({ user, day }: { user: string; day: string }, options: unknown) => {
              ran.push(`${user}/${day}`);
              ids.push((options as { vouchCredential: Credential }).vouchCredential.id);
              return `free on ${day}`;
            },
          }),
        },
        { signer: keeps, resource: 'calendar:{user}/{day}' },
      );
      const first = run(tools);
      await new Promise((r) => setTimeout(r, 50));
      const second = await run(tools);
      release();
      expect(second, kind).toBe('free on mon');
      expect(String(await first), kind).toContain('the signer gave back a credential it gave before');
      expect(ran, kind).toEqual(['alice/mon']);
      expect(String(await run(tools)), kind).toContain('the signer gave back a credential it gave before');
    }
  });

  test('an adapter around an AgentIdentity uses its credential once, and only the copy the AgentIdentity gave', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const given: unknown[] = [];
    const adapter = (change: (made: unknown) => unknown) =>
      giving(agent, async (request) => {
        const made = await agent.sign(request as never);
        given.push(made);
        return change(made);
      });
    const ran: string[] = [];
    const as = (change: (made: unknown) => unknown) =>
      signAiSdkTools({ readDay: readDayTool(ran) }, { signer: adapter(change), resource: '{user}/{day}' });
    expect(await run(as((made) => made))).toBe('free on mon');
    expect(String(await run(as((made) => JSON.parse(JSON.stringify(made)))))).toContain(
      'the signer gave back a copy of the credential its AgentIdentity made: hand back the very object AgentIdentity.sign returned',
    );
    expect(String(await run(as(() => given[0])))).toContain('the signer gave back a credential it gave before');
    expect(ran).toEqual(['alice/mon']);
  });

  test('a credential a helper took in never runs a second call, even one that overlaps', async () => {
    // The second call is signed as it should be, and its onSigned keeps the
    // credential in an audit list. The signer of the first, still at work,
    // gives back that very credential from the list. Before: both calls ran.
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const audit: unknown[] = [];
    let secondSigned!: () => void;
    const signedOnce = new Promise<void>((r) => (secondSigned = r));
    let calls = 0;
    const fromTheAudit = giving(agent, async (request) => {
      calls += 1;
      if (calls === 1) {
        await signedOnce;
        return audit[0];
      }
      return agent.signer.sign(request as never);
    });
    const ran: string[] = [];
    const tools = signAiSdkTools(
      { readDay: readDayTool(ran) },
      {
        signer: fromTheAudit,
        resource: 'calendar:{user}/{day}',
        onSigned: (credential) => {
          audit.push(credential);
          secondSigned();
        },
      },
    );
    const first = run(tools);
    await new Promise((r) => setTimeout(r, 20));
    expect(await run(tools)).toBe('free on mon');
    expect(String(await first)).toContain('the signer gave back a credential it gave before');
    expect(ran).toEqual(['alice/mon']);
  });
});

describe('the input a tool gets', () => {
  type Execute = { execute: (i: unknown, o: unknown) => Promise<unknown> };

  /** A tool that keeps the input it got and the resource its credential names. */
  function seeing(seen: unknown[][]) {
    return {
      description: 'Charge an invoice',
      inputSchema: {},
      execute: async (input: Record<string, unknown>, options: unknown) => {
        const intent = (options as { vouchCredential: { credentialSubject: { intent: Record<string, unknown> } } })
          .vouchCredential.credentialSubject.intent;
        seen.push([input.id, intent.resource, Object.isFrozen(input)]);
        return 'ok';
      },
    };
  }

  test('a getter is read once: the tool gets the value the call was signed for', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    let reads = 0;
    const input: Record<string, unknown> = {};
    Object.defineProperty(input, 'id', { enumerable: true, get: () => (++reads === 1 ? 'inv-1' : 'inv-666') });
    const seen: unknown[][] = [];
    const tools = signAiSdkTools({ charge: seeing(seen) }, { signer: agent, resource: 'invoices/{id}', onRefused: 'throw' });
    expect(await (tools.charge as unknown as Execute).execute(input, {})).toBe('ok');
    expect(seen).toEqual([['inv-1', 'invoices/inv-1', true]]);
  });

  test('a change to the input while the signer works never reaches the tool', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const slow = {
      did: agent.did,
      signer: agent.signer,
      async sign(opts: never) {
        await new Promise((r) => setTimeout(r, 30));
        return agent.sign(opts);
      },
    };
    const seen: unknown[][] = [];
    const tools = signAiSdkTools({ charge: seeing(seen) }, { signer: slow as never, resource: 'invoices/{id}', onRefused: 'throw' });
    const input: Record<string, unknown> = { id: 'inv-1', nested: { note: 'a' } };
    const done = (tools.charge as unknown as Execute).execute(input, {});
    setTimeout(() => {
      input.id = 'inv-666';
    }, 10);
    expect(await done).toBe('ok');
    expect(seen).toEqual([['inv-1', 'invoices/inv-1', true]]);
    expect(input.id).toBe('inv-666');
    expect(Object.isFrozen(input)).toBe(false);
  });

  test('an input that cannot be copied is refused, and the tool does not run', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const seen: unknown[][] = [];
    const tools = signAiSdkTools({ charge: seeing(seen) }, { signer: agent, resource: 'invoices/{id}' });
    const input: Record<string, unknown> = {};
    Object.defineProperty(input, 'id', {
      enumerable: true,
      get: () => {
        throw new Error('the id is gone');
      },
    });
    const said = String(await (tools.charge as unknown as Execute).execute(input, {}));
    expect(said).toContain('charge was not run: the tool input cannot be copied (the id is gone)');
    expect(seen).toEqual([]);
  });

  test('an input that is not plain JSON values is refused, and the tool does not run', async () => {
    // Freezing keeps none of these from changing, and none is signed as the
    // tool would get it. Before: they were copied as they were, and a URL or
    // a class instance came out as something else.
    class Money {
      constructor(public cents: number) {}
    }
    const loop: Record<string, unknown> = { id: 'inv-1' };
    loop.again = { back: loop };
    const schemaSays = ' (a schema transform that makes a class or a URL cannot be signed as is)';
    const dateSays =
      ': keep that field a string in the schema (such as z.string().datetime()) and make the Date inside the tool';
    const cases: Array<[string, unknown, string, string]> = [
      ['a class instance', { id: 'inv-1', money: new Money(500) }, 'input.money is a Money object', schemaSays],
      ['a URL', { id: 'inv-1', url: new URL('https://example.com/a') }, 'input.url is a URL object', schemaSays],
      ['a typed array', { id: 'inv-1', data: new Uint8Array([1, 2]) }, 'input.data is a Uint8Array object', schemaSays],
      ['a Map', { id: 'inv-1', notes: new Map([['a', 1]]) }, 'input.notes is a Map object', schemaSays],
      ['a Set', { id: 'inv-1', tags: new Set(['a']) }, 'input.tags is a Set object', schemaSays],
      ['a Date', { id: 'inv-1', due: new Date(0) }, 'input.due is a Date object', dateSays],
      ['a function', { id: 'inv-1', call: () => 1 }, 'input.call is a function', schemaSays],
      ['a number that is not finite', { id: 'inv-1', total: Number.NaN }, 'input.total is the number NaN', schemaSays],
      ['a big integer', { id: 'inv-1', total: 5n }, 'input.total is a bigint', schemaSays],
      ['a value in a list', { id: 'inv-1', items: [{ due: new Date(0) }] }, 'input.items[0].due is a Date object', dateSays],
      ['an odd field name', { id: 'inv-1', 'two words': new Map() }, 'input["two words"] is a Map object', schemaSays],
      ['a value inside itself', loop, 'input.again.back is a value it is inside', schemaSays],
      ['an input that is a class instance', new Money(5), 'input is a Money object', schemaSays],
    ];
    const agent = await AgentIdentity.create(undefined, { persist: false });
    for (const [kind, input, where, says] of cases) {
      const seen: unknown[][] = [];
      const tools = signAiSdkTools({ charge: seeing(seen) }, { signer: agent, resource: 'invoices/{id}' });
      const said = String(await (tools.charge as unknown as Execute).execute(input, {}));
      expect(said, kind).toContain(`charge was not run: ${where}, and a tool input must be plain JSON values${says}`);
      expect(seen, kind).toEqual([]);
    }
  });

  test('plain JSON values run: objects with no prototype, lists, and one value in two places', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const seen: unknown[][] = [];
    const tools = signAiSdkTools({ charge: seeing(seen) }, { signer: agent, resource: 'invoices/{id}', onRefused: 'throw' });
    const shared = { note: 'a' };
    const input = Object.assign(Object.create(null) as Record<string, unknown>, {
      id: 'inv-1',
      lines: [1, 'two', null, true, { at: shared }],
      again: shared,
    });
    expect(await (tools.charge as unknown as Execute).execute(input, {})).toBe('ok');
    expect(seen).toEqual([['inv-1', 'invoices/inv-1', true]]);
  });
});

describe('the fields of the intent compare as in Python (tests/test_signed_refuses.py)', () => {
  const ABSENT = Symbol('absent');
  const rows: Array<[string, unknown, unknown, boolean]> = [
    ['a whole number', 5, 5, true],
    ['a whole number handed back as a fraction', 5.0, 5, true],
    ['a fraction', 2.5, 2.5, true],
    ['another number', 6, 5, false],
    ['true for 1', true, 1, false],
    ['1 for true', 1, true, false],
    ['false for 0', false, 0, false],
    ['true for true', true, true, true],
    ['text for a number', '5', 5, false],
    ['text in another Unicode form', 'cafe\u0301', 'caf\u00e9', false],
    ['text in another case', 'Bank', 'bank', false],
    ['null for nothing', null, ABSENT, false],
    ['nothing for null', ABSENT, null, false],
    ['nothing for nothing', ABSENT, ABSENT, true],
    ['an object with another field', { maxSpend: 5, x: 1 }, { maxSpend: 5 }, false],
    ['a list in another order', ['a', 'b'], ['b', 'a'], false],
    ['the same object', { maxSpend: 5.0 }, { maxSpend: 5 }, true],
  ];
  const intent = (value: unknown) => (value === ABSENT ? { action: 'pay' } : { action: 'pay', amount: value });
  test.each(rows)('%s', (_, made, meant, same) => {
    expect(sameValue(JSON.parse(JSON.stringify(intent(made))), intent(meant))).toBe(same);
  });
});

describe('AgentIdentity.sign, AgentIdentity.delegate, sign() and Under.sign check what comes back', () => {
  test('they give back a credential checked once, and the same credential is never given twice', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const signed = await agent.sign({ action: 'read', target: 't', resource: 'r' });
    const list = (globalThis as unknown as Record<symbol, { ids: Map<string, unknown> }>)[
      Symbol.for('vouch-protocol.credentials-signers-gave.v1')
    ];
    expect(list.ids.has(signed.id as string)).toBe(true);
    const keys = await generateIdentity('example.com');
    expect((await sign(keys, { action: 'read', target: 't', resource: 'r' })).issuer).toBe(keys.did);
    const someone = await AgentIdentity.create(undefined, { persist: false });
    const grant = await agent.delegate({ action: 'read', target: 't', resource: 'r/', to: someone.did });
    expect(list.ids.has(grant.id as string)).toBe(true);
    const third = await AgentIdentity.create(undefined, { persist: false });
    const sub = await someone.delegate({ action: 'read', target: 't', resource: 'r/x/', to: third.did, parentCredential: grant });
    expect(typeof (sub.credentialSubject as unknown as Credential).parentGrantDigest).toBe('string');
    expect((await third.sign({ action: 'read', target: 't', resource: 'r/x/1', parentCredential: [grant, sub] })).issuer).toBe(
      third.did,
    );
    // A credential with a window of its own choosing is checked at that time.
    const past = new Date(Date.now() - 3_600_000);
    expect((await agent.sign({ action: 'read', target: 't', resource: 'r', validFrom: past, validSeconds: 60 })).issuer).toBe(
      agent.did,
    );
    const again = { sign: async () => signed };
    await expect(new Under().sign(again as never, { action: 'read', target: 't', resource: 'r' })).rejects.toThrow(
      'the signer gave back a credential it gave before',
    );
  });
});

type Credential = Record<string, unknown>;
