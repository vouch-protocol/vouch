/** The guard's extras under attack: tamper, replay, wrong key, malformed input and outages. */
import { beforeEach, describe, expect, test, vi } from 'vitest';

import {
  A2A_EXTENSION_URI,
  AgentIdentity,
  checkAgentCard,
  checkToolCall,
  Guard,
  HasuraWebhook,
  HTTPRevocationStore,
  MemoryReplayStore,
  policyFromObject,
  RevocationRegistry,
  RevocationUnavailable,
  type GuardOptions,
} from '../src';

beforeEach(() => void vi.spyOn(console, 'error').mockImplementation(() => {}));

const agentOf = () => AgentIdentity.create(undefined, { persist: false });

function guardFor(did: string, options: GuardOptions = {}, extra: Record<string, unknown> = {}): Guard {
  const policy = policyFromObject(
    {
      version: 1,
      target: 'files',
      trust: { issuers: [did] },
      checks: { revocation: false },
      rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
      ...extra,
    },
    { env: {} },
  );
  return new Guard(policy, { replayStore: new MemoryReplayStore(), ...options });
}

const read = { action: 'read', target: 'files', resource: 'reports/q3' };
const call = { action: 'read', resource: 'reports/q3' };

describe('a guard with a revocation registry', () => {
  test('a registry that fails, hangs or answers nonsense refuses and uses nothing up', async () => {
    const agent = await agentOf();
    const credential = await agent.sign({ intent: read });
    let mode: 'hang' | 'throw' | 'nonsense' | 'fine' = 'hang';
    const guard = guardFor(
      agent.did!,
      {
        revocationRegistry: {
          isRevoked: ((): unknown => {
            if (mode === 'hang') return new Promise(() => {});
            if (mode === 'throw') throw new TypeError('down');
            return mode === 'nonsense' ? 'no' : false;
          }) as () => boolean,
        },
      },
      { network: { fetchBudget: '1s' } },
    );
    for (const bad of ['hang', 'throw', 'nonsense'] as const) {
      mode = bad;
      expect((await guard.check(credential, call)).reason).toBe('revocation status unavailable');
    }
    mode = 'fine';
    expect((await guard.check(credential, call)).allowed).toBe(true);
    expect((await guard.check(credential, call)).reason).toBe('credential already used');
  });

  test('a store that owes eight answers is not asked a ninth time', async () => {
    const agent = await agentOf();
    let asked = 0;
    const guard = guardFor(
      agent.did!,
      { revocationRegistry: { isRevoked: () => (asked++, new Promise<boolean>(() => {})) } },
      { network: { fetchBudget: '1s' } },
    );
    const credentials = await Promise.all(Array.from({ length: 2 }, () => agent.sign({ intent: read })));
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      for (let i = 0; i < 10; i++) {
        const decided = guard.check(credentials[i % 2], call);
        await vi.advanceTimersByTimeAsync(2000);
        expect((await decided).allowed).toBe(false);
      }
    } finally {
      vi.useRealTimers();
    }
    expect(asked).toBe(8);
  });

  test('a registry without isRevoked is refused at start', async () => {
    const agent = await agentOf();
    expect(() => guardFor(agent.did!, { revocationRegistry: {} as never })).toThrow(/isRevoked/);
  });

  test('a failed fetch of a domain list is not remembered', async () => {
    let fail = true;
    const store = new HTTPRevocationStore({
      transport: async () => {
        if (fail) throw new Error('down');
        return null;
      },
    });
    await expect(store.isRevoked('did:web:a.example')).rejects.toBeInstanceOf(RevocationUnavailable);
    fail = false;
    expect(await store.isRevoked('did:web:a.example')).toBe(false);
  });

  test('a delayed revocation counts from its second on', async () => {
    const registry = new RevocationRegistry({ checkRemote: false });
    await registry.revoke('did:web:a.example', 'lost', { effectiveFrom: Math.floor(Date.now() / 1000) + 3600 });
    expect(await registry.isRevoked('did:web:a.example')).toBe(false);
    await registry.revoke('did:web:a.example', 'lost');
    expect(await registry.isRevoked('did:web:a.example')).toBe(true);
    expect((await registry.exportForWellknown()).revocations).toHaveLength(1);
    expect(await registry.reinstate('did:web:a.example')).toBe(true);
    expect(await registry.isRevoked('did:web:a.example')).toBe(false);
  });
});

describe('an amount asked for', () => {
  test('is not asked for a credential that fails an earlier check, and a failure refuses', async () => {
    const agent = await agentOf();
    const other = await agentOf();
    const guard = guardFor(agent.did!);
    const amount = vi.fn(async () => 5);
    const forged = await other.sign({ intent: { ...read, amount: 5 } });
    expect((await guard.check({ ...forged, issuer: agent.did }, { ...call, amount })).allowed).toBe(false);
    expect(amount).not.toHaveBeenCalled();
    const credential = await agent.sign({ intent: { ...read, amount: 5 } });
    const broken = await guard.check(credential, { ...call, amount: () => Promise.reject(new RangeError('x')) });
    expect([broken.reason, broken.note]).toEqual(['credential does not match request', 'RangeError']);
    expect((await guard.check(credential, { ...call, amount })).allowed).toBe(true);
  });
});

describe('agent cards', () => {
  const signed = (card: object, agent: AgentIdentity) => agent.signAgentCard(card);
  const card = { name: 'Billing', url: 'https://agents.acme.example/a2a' };

  test('tampered, wrong key and replayed cards are refused; a refused one is not used up', async () => {
    const agent = await agentOf();
    const other = await agentOf();
    const guard = guardFor(agent.did!);
    const good = await signed(card, agent);
    expect((await checkAgentCard(guard, { ...good, extra: 1 }, { singleUse: true })).reason).toBe(
      'credential does not match request',
    );
    expect((await checkAgentCard(guard, await signed(card, other))).reason).toBe('untrusted issuer');
    expect((await checkAgentCard(guard, good, { singleUse: true })).allowed).toBe(true);
    expect((await checkAgentCard(guard, good, { singleUse: true })).reason).toBe('credential already used');
    for (const junk of [null, 'card', 7, []]) {
      expect((await checkAgentCard(guard, junk)).reason).toBe('credential not readable');
    }
  });

  test('a card is signed with and without the extension, and under a grant', async () => {
    const [agent, company] = [await agentOf(), await agentOf()];
    const guard = guardFor(agent.did!);
    const declares = { ...card, capabilities: { extensions: [{ uri: A2A_EXTENSION_URI }] } };
    for (const given of [card, declares]) {
      const before = JSON.stringify(given);
      const good = await agent.signAgentCard(given, { validSeconds: 60 });
      expect((await checkAgentCard(guard, good)).allowed).toBe(true);
      expect((await checkAgentCard(guard, { ...good, name: 'Other' })).allowed).toBe(false);
      expect([JSON.stringify(given), 'vouchCredential' in good]).toEqual([before, given === card]);
    }
    const parentCredential = await company.delegate({
      to: agent.did!,
      action: 'operate',
      target: card.url,
      resource: 'a2a:agent-card',
    });
    const under = await agent.signAgentCard(card, { parentCredential });
    const rooted = guardFor(company.did!, {}, { trust: { roots: [company.did] } });
    expect((await checkAgentCard(rooted, under)).allowed).toBe(true);
    const wider = { ...card, additionalInterfaces: [{ url: 'https://other.example/' }] };
    await expect(agent.signAgentCard(wider, { parentCredential })).rejects.toThrow('https://other.example/');
  });

  test('the AgentCard of @a2a-js/sdk is signed as its server sends it', async (context) => {
    // Where the library is installed. The name is the one that Mastra gives it.
    const library = '@a2a-js/sdk-v1';
    const a2a = await import(library).catch(() => undefined);
    if (!a2a) return context.skip();
    const agent = await agentOf();
    const guard = guardFor(agent.did!);
    const made = a2a.AgentCard.fromJSON({
      name: 'Billing',
      supportedInterfaces: [{ url: card.url, protocolBinding: 'JSONRPC', protocolVersion: '1.0' }],
      capabilities: { streaming: false, extensions: [{ uri: A2A_EXTENSION_URI }] },
      securitySchemes: { key: { apiKeySecurityScheme: { location: 'header', name: 'x-key' } } },
    });
    // Its server sends JSON.stringify of the card it is given.
    const text = JSON.stringify(await agent.signAgentCard(made));
    expect((await checkAgentCard(guard, text)).allowed).toBe(true);
    expect((await checkAgentCard(guard, text.replace('Billing', 'Other'))).allowed).toBe(false);
  });

  test('a very deeply nested card is refused, not a crash', async () => {
    const agent = await agentOf();
    let deep: unknown = 'https://other.example/';
    for (let i = 0; i < 100_000; i++) deep = [deep];
    const decision = await checkAgentCard(guardFor(agent.did!), { ...(await signed(card, agent)), deep });
    expect(decision.allowed).toBe(false);
  });
});

describe('OpenAI and Hasura', () => {
  test('a tool call is used once, and its arguments are held to what was signed', async () => {
    const agent = await agentOf();
    const guard = guardFor(agent.did!);
    const credential = await agent.sign({ intent: { action: 'book', target: 'files', resource: '{"city":"Oslo"}' } });
    const tool = (args: unknown) => ({ function: { name: 'book', arguments: args } });
    for (const junk of [null, 'x', {}, { function: 3 }, tool('{"city":"Rome"}'), tool('['.repeat(100_000))]) {
      expect((await checkToolCall(guard, junk, credential)).allowed).toBe(false);
    }
    expect((await checkToolCall(guard, tool('{"city":"Oslo"}'), credential)).allowed).toBe(true);
    expect((await checkToolCall(guard, tool('{"city":"Oslo"}'), credential)).reason).toBe('credential already used');
  });

  test('the webhook takes Headers, and refuses a replay', async () => {
    const agent = await agentOf();
    const webhook = new HasuraWebhook(guardFor(agent.did!), { resource: 'graphql' });
    const credential = JSON.stringify(
      await agent.sign({ intent: { action: 'hasura.request', target: 'files', resource: 'graphql' } }),
    );
    const [ok, body] = await webhook.authenticate(new Headers({ 'vouch-credential': credential }));
    expect([ok, body['X-Hasura-User-Id']]).toEqual([true, agent.did]);
    expect(await webhook.authenticate({ 'vouch-credential': credential })).toEqual([
      false,
      { error: 'credential already used' },
    ]);
    expect(await webhook.authenticate({ 'vouch-credential': [credential, credential] })).toEqual([
      false,
      { error: 'credential not readable' },
    ]);
    expect(() => new HasuraWebhook(guardFor(agent.did!), { resource: '' })).toThrow(/needs resource/);
  });
});
