/**
 * The guard engine: one decision, in a fixed order, with fixed refusals.
 * Ported from the requireSigned / guardTools / guardMcp suites when the
 * guards became one engine (vouch/guard/_engine.py is the reference).
 */

import {
  AgentIdentity,
  Guard,
  MemoryReplayStore,
  PolicyError,
  REASONS,
  Refused,
  Signer,
  StatusList,
  buildStatusListCredential,
  buildStatusListEntry,
  buildVouchCredential,
  callResource,
  checkRequest,
  encodeEd25519Public,
  httpResource,
  loadPolicy,
  policyFromObject,
  requireAll,
  requireGuard,
  statusFor,
} from '../src';

import { generateKeyPairSync } from 'crypto';
import { mkdtempSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

import { vi } from 'vitest';

const TARGET = 'files';
const ALL = [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }];

function guard(trust: Record<string, unknown>, extra: Record<string, unknown> = {}, store?: MemoryReplayStore) {
  const policy = policyFromObject(
    { version: 1, target: TARGET, trust, checks: { revocation: false }, rules: ALL, ...extra },
    { env: {} },
  );
  return new Guard(policy, { replayStore: store ?? new MemoryReplayStore() });
}

function intent(action = 'read', resource = 'reports/q3', target = TARGET) {
  return { action, target, resource };
}

function spyStore(): { store: MemoryReplayStore; calls: string[] } {
  const inner = new MemoryReplayStore();
  const calls: string[] = [];
  const store = {
    checkAndMark: (...a: Parameters<MemoryReplayStore['checkAndMark']>) => {
      calls.push('mark');
      return inner.checkAndMark(...a);
    },
  } as unknown as MemoryReplayStore;
  return { store, calls };
}

describe('building a guard', () => {
  test('a guard must be told who may call', () => {
    expect(() => guard({})).toThrow(PolicyError);
    expect(() => guard({})).toThrow(/who may call/);
  });

  test('a guard with no rules refuses to be built', () => {
    const p = policyFromObject({ version: 1, trust: { allowAnyIssuer: true } }, { env: {} });
    expect(() => new Guard(p)).toThrow(/no rules/);
  });

  test('unknown keys and bad durations are policy errors, all reported together', () => {
    expect(() =>
      policyFromObject({ version: 1, trust: { isuers: [] }, credential: { maxLifetime: 3600 } }, { env: {} }),
    ).toThrow(/unknown key "isuers"[\s\S]*duration/);
  });

  test('a root that is not a DID or a domain is refused', () => {
    expect(() => guard({ roots: ['not-a-root'] })).toThrow(/is not a DID or a domain name/);
  });

  test('requiring a chain without roots, and delegates without roots, are errors', () => {
    expect(() => guard({ allowAnyIssuer: true }, { checks: { chain: 'required' } })).toThrow(/nothing says where/);
    expect(() => guard({ allowAnyIssuer: true, acceptDelegates: true })).toThrow(/needs trust.roots/);
  });

  test('the vocabulary is the Python one', () => {
    expect(REASONS).toContain('credential does not match request');
    expect(REASONS).toContain('no live session');
    expect(REASONS).toContain('intent not fresh');
    expect(REASONS).toContain('credential not readable');
    expect(REASONS).toContain('request body too large');
    expect(REASONS.length).toBe(26);
  });
});

describe('the decision', () => {
  test('a credential for exactly this call is accepted once', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const signed = await agent.sign(intent());
    expect((await g.check(signed, { action: 'read', resource: 'reports/q3' })).allowed).toBe(true);
    const again = await g.check(signed, { action: 'read', resource: 'reports/q3' });
    expect(again.reason).toBe('credential already used');
  });

  test('an untrusted issuer is refused before verifying or remembering anything', async () => {
    const trusted = await AgentIdentity.create(undefined, { persist: false });
    const stranger = await AgentIdentity.create(undefined, { persist: false });
    const { store, calls } = spyStore();
    const g = guard({ issuers: [trusted.did] }, {}, store);
    const d = await g.check(await stranger.sign(intent()), { action: 'read', resource: 'reports/q3' });
    expect([d.reason, d.detail]).toEqual(['untrusted issuer', stranger.did]);
    expect(calls).toEqual([]);
  });

  test('a refusal never uses the credential up', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const signed = await agent.sign(intent());
    const wrong = await g.check(signed, { action: 'read', resource: 'reports/q4' });
    expect([wrong.reason, wrong.detail]).toEqual([
      'credential does not match request',
      'intent.resource does not match these arguments',
    ]);
    expect((await g.check(signed, { action: 'read', resource: 'reports/q3' })).allowed).toBe(true);
  });

  test('the action and target details match the Python wording', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const d = await g.check(await agent.sign(intent('write')), { action: 'read', resource: 'reports/q3' });
    expect(d.detail).toBe("intent.action is 'write', called 'read'");
    const t = await g.check(await agent.sign(intent('read', 'reports/q3', 'mail')), { action: 'read', resource: 'reports/q3' });
    expect(t.detail).toBe("intent.target is 'mail', this server is 'files'");
  });

  test('a policy with no target says so, when it wraps a handler and when it is asked', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const policy = policyFromObject(
      { version: 1, trust: { issuers: [agent.did] }, checks: { revocation: false }, rules: ALL },
      { env: {} },
    );
    const g = new Guard(policy, { replayStore: new MemoryReplayStore() });
    expect(() => requireGuard(g, async () => 'ran')).toThrow('the policy does not say what callers sign for');
    const d = await g.check(await agent.sign(intent()), { action: 'read', resource: 'reports/q3' });
    expect([d.allowed, d.detail]).toEqual([false, 'the policy has no target, the name callers sign for']);
  });

  test('unreadable credentials get fixed details', async () => {
    const g = guard({ allowAnyIssuer: true });
    const call = { action: 'read', resource: 'reports/q3' };
    for (const none of [undefined, null, '']) {
      const d = await g.check(none, call);
      expect([d.reason, d.detail]).toEqual(['no credential', undefined]);
    }
    for (const [sent, detail] of [
      ['not json', 'not valid JSON'],
      ['[1]', 'credential must be a JSON object'],
      [[], 'credential must be a JSON object'],
      [0, 'credential must be a JSON object'],
      ['['.repeat(200) + ']'.repeat(200), 'nested too deeply'],
      ['x'.repeat(300_000), 'credential too large'],
      // The same limits and the same words in Python, TypeScript and Go.
      ['{"a":'.repeat(65) + '1' + '}'.repeat(65), 'nested too deeply'],
      ['{"issuer": NaN}', 'not valid JSON'],
      ['{"a": 1e400}', 'not valid JSON'],
      [`{"a": 1${'0'.repeat(400)}}`, 'not valid JSON'],
      [`{"a": 1${'0'.repeat(5000)}}`, 'not valid JSON'],
      [{ a: Infinity }, 'credential must be a JSON object'],
      [{ a: 1n }, 'credential must be a JSON object'],
      [{ padding: 'x'.repeat(300_000) }, 'credential too large'],
    ]) {
      const d = await g.check(sent, call);
      expect([d.reason, d.detail]).toEqual(['credential not readable', detail]);
    }
    expect((await g.check({}, call)).detail).toBe('no issuer');
    expect((await g.check('{"issuer": ["did:key:z6Mk"]}', call)).detail).toBe('no issuer');
    expect((await g.check('{"a":'.repeat(64) + '1' + '}'.repeat(64), call)).detail).toBe('no issuer');
  });

  test('a forged signature from a trusted issuer does not verify', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const signed = (await agent.sign(intent())) as unknown as Record<string, Record<string, unknown>>;
    signed.proof.proofValue = 'z' + '1'.repeat(86);
    const d = await g.check(signed, { action: 'read', resource: 'reports/q3' });
    expect([d.reason, d.detail]).toEqual(['credential did not verify', 'signature, issuer binding, or validity window failed']);
  });

  test('a genuine credential gets the rules reason; a forged one only its verification failure', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const policy = policyFromObject(
      {
        version: 1,
        target: TARGET,
        trust: { issuers: [agent.did] },
        checks: { revocation: false },
        rules: [{ did: agent.did, allow: [{ action: 'read', resource: 'reports/**' }] }],
      },
      { env: {} },
    );
    const g = new Guard(policy, { replayStore: new MemoryReplayStore() });
    const outside = await agent.sign(intent('read', 'secrets/k'));
    expect((await g.check(outside, { action: 'read', resource: 'secrets/k' })).reason).toBe('resource outside scope');
    expect((await g.check(outside, { action: 'read', resource: 'secrets/k' })).reason).toBe('resource outside scope');
    const forged = (await agent.sign(intent('read', 'secrets/k'))) as unknown as Record<string, Record<string, unknown>>;
    forged.proof.proofValue = 'z' + '1'.repeat(86);
    expect((await g.check(forged, { action: 'read', resource: 'secrets/k' })).reason).toBe('credential did not verify');
  });

  test('a long-lived credential is refused', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const d = await g.check(await agent.sign({ ...intent(), validSeconds: 20 * 3600 } as never), {
      action: 'read',
      resource: 'reports/q3',
    });
    expect(d.detail).toBe('validity window is longer than this server accepts');
  });
});

describe('network.fetchHosts', () => {
  const call = { action: 'read', resource: 'reports/q3' };
  const fenced = (hosts: string[]) =>
    guard({ allowAnyIssuer: true }, { network: { fetchHosts: hosts, didResolution: false } });

  test.each(['attacker.acme.com', 'acme.com%3A8443', 'deep.attacker.acme.com'])(
    'names hosts exactly, so %s is outside ["acme.com"]',
    async (domain) => {
      const agent = await AgentIdentity.create(domain, { persist: false });
      const d = await fenced(['acme.com']).check(await agent.sign(intent()), call);
      expect(d.allowed).toBe(false);
      expect(d.note).toBe('host not in fetchHosts');
    },
  );

  test('a listed subdomain and a listed port are inside', async () => {
    for (const [domain, listed] of [
      ['auth.acme.com', 'auth.acme.com'],
      ['acme.com%3A8443', 'acme.com:8443'],
    ]) {
      const agent = await AgentIdentity.create(domain, { persist: false });
      const d = await fenced([listed]).check(await agent.sign(intent()), call);
      // Offline here, so it does not verify; it is not stopped by fetchHosts.
      expect(d.note).not.toBe('host not in fetchHosts');
    }
  });
});

describe('trusted roots and chains', () => {
  test('a credential without a chain from a non-root is refused before verification', async () => {
    const root = await AgentIdentity.create(undefined, { persist: false });
    const other = await AgentIdentity.create(undefined, { persist: false });
    const { store, calls } = spyStore();
    const g = guard({ roots: [root.did], issuers: [other.did] }, {}, store);
    const d = await g.check(await other.sign(intent()), { action: 'read', resource: 'reports/q3' });
    expect([d.reason, d.detail]).toEqual(['credential did not verify', 'delegation chain required']);
    expect(calls).toEqual([]);
  });

  test('a root signing for itself is accepted', async () => {
    const root = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ roots: [root.did] });
    expect((await g.check(await root.sign(intent()), { action: 'read', resource: 'reports/q3' })).allowed).toBe(true);
  });

  test('an unlisted delegate whose chain starts at a root is accepted within its grant', async () => {
    const root = await AgentIdentity.create(undefined, { persist: false });
    const worker = await AgentIdentity.create(undefined, { persist: false });
    const grant = await root.delegate({ ...intent(), resource: 'reports', to: worker.did } as never);
    const child = await worker.sign({ ...intent(), parentCredential: grant } as never);
    const g = guard({ roots: [root.did] });
    expect((await g.check(child, { action: 'read', resource: 'reports/q3' })).allowed).toBe(true);
    const closed = guard({ roots: [root.did], acceptDelegates: false });
    const again = await worker.sign({ ...intent(), parentCredential: grant } as never);
    expect((await closed.check(again, { action: 'read', resource: 'reports/q3' })).reason).toBe('untrusted issuer');
  });

  test('a delegation grant is not a call credential', async () => {
    const root = await AgentIdentity.create(undefined, { persist: false });
    const worker = await AgentIdentity.create(undefined, { persist: false });
    const grant = await root.delegate({ ...intent(), to: worker.did } as never);
    const d = await guard({ issuers: [root.did] }).check(grant, { action: 'read', resource: 'reports/q3' });
    expect(d.detail).toBe('a delegation grant is not a call credential');
  });
});

describe('equivocation proofs and authority', () => {
  test('authority facts are asked only with a source, and a stale epoch refuses on the sensitive tier', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const policy = policyFromObject(
      { version: 1, target: TARGET, trust: { issuers: [agent.did] }, checks: { revocation: false }, rules: ALL },
      { env: {} },
    );
    const g = new Guard(policy, {
      replayStore: new MemoryReplayStore(),
      authoritySource: () => ({ lastSeenEpoch: 6, livePassEpoch: 5 }),
    });
    const d = await g.check(await agent.sign(intent()), { action: 'read', resource: 'reports/q3', tier: 'sensitive' });
    expect(d.reason).toBe('authority not fresh');
    expect(d.note).toMatch(/authority_epoch_stale/);
    const routine = await g.check(await agent.sign(intent()), { action: 'read', resource: 'reports/q3' });
    expect(routine.allowed).toBe(true);
  });

  test('what a revoked authority says does not count', async () => {
    const [agent, boss] = [await AgentIdentity.create(undefined, { persist: false }), await AgentIdentity.create(undefined, { persist: false })];
    const folder = mkdtempSync(join(tmpdir(), 'authority-'));
    const file = join(folder, 'vouch-policy.json');
    const authority = { enforceEpoch: true };
    const freshness = { tiers: { sensitive: { authority } } };
    const text = { version: 1, target: TARGET, trust: { issuers: [agent.did] }, checks: { revocation: false }, rules: ALL, freshness };
    writeFileSync(file, JSON.stringify(text), { mode: 0o600 });
    const source = () => ({
      lastSeenEpoch: 1,
      state: { issuer: boss.did },
      trustedAuthorities: [boss.did],
    });
    const call = { action: 'read', resource: 'reports/q3', tier: 'sensitive' };
    for (const [revoked, note] of [
      [[{ did: boss.did }], 'authority_revoked'],
      [[{ did: 'did:web:other.example' }], 'authority_state_missing'], // it is not signed
    ]) {
      writeFileSync(join(folder, 'vouch-revoked.json'), JSON.stringify({ version: 1, revoked }), { mode: 0o600 });
      const g = new Guard(loadPolicy(file, { env: {} }), { replayStore: new MemoryReplayStore(), authoritySource: source, log: false });
      const d = await g.check(await agent.sign(intent()), call);
      expect([d.reason, d.note]).toEqual(['authority not fresh', note]);
    }
  });

  test('a live pass this engine cannot check is no live session', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const d = await g.check(await agent.sign(intent()), { action: 'read', resource: 'reports/q3', livePass: {} });
    expect(d.reason).toBe('no live session');
  });
});

describe('plain handlers', () => {
  test('requireGuard runs a handler only for a credential for exactly this call', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const writeFile = requireGuard(g, async (args: { path: string }) => `wrote ${args.path}`, { action: 'write' });
    const signed = await agent.sign(intent('write', callResource({ path: '/x' })));
    expect(await writeFile({ path: '/x', credential: signed })).toBe('wrote /x');
    await expect(writeFile({ path: '/x' })).rejects.toBeInstanceOf(Refused);
    const other = await agent.sign(intent('write', callResource({ path: '/y' })));
    await expect(writeFile({ path: '/x', credential: other })).rejects.toThrow(/does not match request/);
  });

  test('requireAll shares one guard, so a credential is accepted once across handlers', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const [a, b] = requireAll(g, [async function tool() { return 'a'; }, async function tool2() { return 'b'; }]);
    const signed = await agent.sign(intent('tool', callResource({})));
    expect(await a({ credential: signed })).toBe('a');
    await expect(a({ credential: signed })).rejects.toThrow(/already used/);
    await expect(b({})).rejects.toThrow(/no credential/);
  });
});

describe('web-standard Request', () => {
  test('a POST binds the URL and the body', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const body = '{"amount":5}';
    const resource = httpResource('POST', 'https://api.example/charge', new TextEncoder().encode(body));
    const cred = JSON.stringify(await agent.sign(intent('charge', resource)));
    const ok = await checkRequest(g, new Request('https://api.example/charge', { method: 'POST', body, headers: { 'Vouch-Credential': cred } }), { action: 'charge' });
    expect(ok.allowed).toBe(true);
    const other = JSON.stringify(await agent.sign(intent('charge', resource)));
    const changed = await checkRequest(
      g,
      new Request('https://api.example/charge', { method: 'POST', body: '{"amount":500}', headers: { 'Vouch-Credential': other } }),
      { action: 'charge' },
    );
    expect(statusFor(changed)).toBe(403);
    const none = await checkRequest(g, new Request('https://api.example/charge', { method: 'POST', body }), { action: 'charge' });
    expect(statusFor(none)).toBe(401);
    const url = 'https://api.example/charge';
    const small = guard({ issuers: [agent.did] }, { credential: { maxBytes: 2048 } });
    const longHeader = await checkRequest(small, new Request(url, { method: 'POST', body, headers: { 'Vouch-Credential': 'a'.repeat(5000) } }), {
      action: 'charge',
    });
    expect([statusFor(longHeader), longHeader.reason, longHeader.detail]).toEqual([413, 'credential not readable', 'credential too large']);
    const longBody = await checkRequest(small, new Request(url, { method: 'POST', body: 'a'.repeat(5000) }), { action: 'charge' });
    expect([statusFor(longBody), longBody.reason, longBody.detail]).toEqual([413, 'request body too large', undefined]);
    // A body that never ends is read up to the limit and no further.
    let given = 0;
    const endless = new ReadableStream<Uint8Array>({
      pull(controller) {
        given += 1;
        controller.enqueue(new Uint8Array(1024));
      },
    });
    const streamed = new Request(url, { method: 'POST', body: endless, duplex: 'half' } as RequestInit);
    expect((await checkRequest(small, streamed, { action: 'charge' })).reason).toBe('request body too large');
    expect(given).toBeLessThan(10);
    const damaged = await checkRequest(g, new Request(url, { method: 'POST', body, headers: { 'Vouch-Credential': '{nope' } }), { action: 'charge' });
    expect([statusFor(damaged), damaged.reason, damaged.detail]).toEqual([401, 'credential not readable', 'not valid JSON']);
  });

  test("a resource template is filled from the route's parameters", async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const get = async (signedFor: string, options: Partial<Parameters<typeof checkRequest>[2]>) => {
      const credential = JSON.stringify(await agent.sign(intent('read', signedFor)));
      const request = new Request('https://api.example/reports/q3', { headers: { 'Vouch-Credential': credential } });
      return (await checkRequest(g, request, { action: 'read', ...options })).allowed;
    };
    const resource = 'reports/{name}';
    expect(await get('reports/q3', { resource, params: { name: 'q3' } })).toBe(true);
    expect(await get('reports/q3', { resource, params: { name: 'q4' } })).toBe(false);
    expect(await get('reports//etc/passwd', { resource, params: { name: '/etc/passwd' } })).toBe(false);
    expect(await get('reports', { resource: 'reports' })).toBe(true);
    await expect(get('reports/q3', { resource })).rejects.toThrow('params: c.req.param() in Hono');
    await expect(get('reports/q3', { resource, params: { nam: 'q3' } })).rejects.toThrow('names {name}');
    await expect(get('reports/q3', { resource: 'reports/{name', params: {} })).rejects.toThrow('resource template');
  });

  test("a resource function's result with '*' is refused", async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const show = async (event: string) => {
      const credential = JSON.stringify(await agent.sign(intent('show', `calendar/${event}`)));
      const request = new Request(`https://api.example/cal?event=${encodeURIComponent(event)}`, {
        headers: { 'Vouch-Credential': credential },
      });
      const resource = (r: Request) => `calendar/${new URL(r.url).searchParams.get('event')}`;
      return checkRequest(g, request, { action: 'show', resource });
    };
    for (const event of ['*', '**', 'a*b']) {
      const refused = await show(event);
      expect(refused.allowed).toBe(false);
      expect(refused.detail ?? refused.reason).toMatch(/one name|pattern/);
      // No template is involved, so the detail names none.
      expect(refused.detail ?? '').not.toContain('resource template');
    }
    expect((await show('standup')).allowed).toBe(true);
  });

  test('a template that names none of the path parameters is logged once', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const said = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      for (const name of ['a', 'b']) {
        const credential = JSON.stringify(await agent.sign(intent('wipe', 'trash')));
        const request = new Request(`https://api.example/files/${name}`, { headers: { 'Vouch-Credential': credential } });
        await checkRequest(g, request, { action: 'wipe-fixed', resource: 'trash', params: { name } });
      }
      const lines = said.mock.calls.map((call) => String(call[0])).filter((line) => line.includes('path parameters'));
      expect(lines).toHaveLength(1);
      expect(lines[0]).toContain("'trash'");
      expect(lines[0]).toContain("'trash/{name}'");
    } finally {
      said.mockRestore();
    }
  });

  test('two routes with one action and different templates are each logged', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const said = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      for (const resource of ['first-fixed', 'second-fixed', 'second-fixed']) {
        const credential = JSON.stringify(await agent.sign(intent('open-two', resource)));
        const request = new Request('https://api.example/x', { headers: { 'Vouch-Credential': credential } });
        await checkRequest(g, request, { action: 'open-two', resource, params: { name: 'x' } });
      }
      const lines = said.mock.calls.map((call) => String(call[0])).filter((line) => line.includes('path parameters'));
      expect(lines).toHaveLength(2);
      expect(lines[0]).toContain("'first-fixed'");
      expect(lines[1]).toContain("'second-fixed'");
    } finally {
      said.mockRestore();
    }
  });
});

describe('release 4.0 review', () => {
  test('a window a few nanoseconds over maxLifetime is refused, never accepted twice', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] }, { credential: { maxLifetime: '12h' } });
    const base = (await agent.sign({ ...intent('read', 'r'), validSeconds: 43200 })) as unknown as Record<string, unknown>;
    const { proof: _proof, ...body } = base;
    const from = new Date(Date.parse(body.validFrom as string));
    body.validFrom = from.toISOString();
    body.validUntil = new Date(from.getTime() + 43200 * 1000).toISOString().replace(/Z$/, '0009Z');
    const cred = await agent.signer.attachProof(body as never);
    const allowed: boolean[] = [];
    for (let i = 0; i < 3; i++) allowed.push((await g.check(JSON.parse(JSON.stringify(cred)), { action: 'read', resource: 'r' })).allowed);
    expect(allowed.filter(Boolean).length).toBeLessThanOrEqual(1);
    expect(allowed[0]).toBe(false);
  });

  test('a window of exactly maxLifetime is accepted once, then refused as used', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] }, { credential: { maxLifetime: '12h' } });
    const cred = await agent.sign({ ...intent('read', 'r'), validSeconds: 43200 });
    expect((await g.check(cred, { action: 'read', resource: 'r' })).allowed).toBe(true);
    const again = await g.check(cred, { action: 'read', resource: 'r' });
    expect(again.allowed).toBe(false);
    expect(again.reason).toBe('credential already used');
  });

  test('a did:web issuer that does not percent-decode is a refusal, not a throw', async () => {
    const policy = policyFromObject(
      { version: 1, target: TARGET, trust: { allowAnyIssuer: true }, checks: { revocation: false }, rules: ALL },
      { env: {} },
    );
    const g = new Guard(policy, { replayStore: new MemoryReplayStore() });
    const lines: string[] = [];
    const spy = vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => {
      lines.push(a.map(String).join(' '));
    });
    try {
      const d = await g.check({ issuer: 'did:web:%E0' }, { action: 'read', resource: 'r' });
      expect(d.allowed).toBe(false);
    } finally {
      spy.mockRestore();
    }
    expect(lines.some((l) => l.includes('DENY'))).toBe(true);
  });

  test('an HTTP credential binds the method', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const forGet = JSON.stringify(await agent.sign(intent('items', httpResource('GET', 'https://api.example/items'))));
    const asDelete = await checkRequest(g, new Request('https://api.example/items', { method: 'DELETE', headers: { 'Vouch-Credential': forGet } }), { action: 'items' });
    expect(statusFor(asDelete)).toBe(403);
    const ok = await checkRequest(g, new Request('https://api.example/items', { method: 'GET', headers: { 'Vouch-Credential': forGet } }), { action: 'items' });
    expect(ok.allowed).toBe(true);
  });

  test('PATCH and DELETE with a body bind the body', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    for (const method of ['PATCH', 'DELETE']) {
      const body = '{"id":7}';
      const resource = httpResource(method, 'https://api.example/items', new TextEncoder().encode(body));
      expect(resource.startsWith(`${method} https://api.example/items#sha256:`)).toBe(true);
      const cred = JSON.stringify(await agent.sign(intent('items', resource)));
      const changed = await checkRequest(
        g,
        new Request('https://api.example/items', { method, body: '{"id":8}', headers: { 'Vouch-Credential': cred } }),
        { action: 'items' },
      );
      expect(statusFor(changed)).toBe(403);
      const cred2 = JSON.stringify(await agent.sign(intent('items', resource)));
      const ok = await checkRequest(g, new Request('https://api.example/items', { method, body, headers: { 'Vouch-Credential': cred2 } }), { action: 'items' });
      expect(ok.allowed).toBe(true);
    }
  });
});

describe('HTTP binding without the body', () => {
  test('bindBody false binds the method and the URL only', async () => {
    const agent = await AgentIdentity.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const cred = JSON.stringify(await agent.sign(intent('charge', 'POST https://api.example/charge')));
    const ok = await checkRequest(
      g,
      new Request('https://api.example/charge', { method: 'POST', body: 'anything', headers: { 'Vouch-Credential': cred } }),
      { action: 'charge', bindBody: false },
    );
    expect(ok.allowed).toBe(true);
  });
});

describe('network.fetchHosts on every fetch', () => {
  const call = { action: 'read', resource: 'reports/q3' };

  test('a pinned did:web outside fetchHosts is never fetched', async () => {
    const agent = await AgentIdentity.create('unlisted.example', { persist: false });
    const asked: string[] = [];
    const policy = policyFromObject(
      {
        version: 1,
        target: TARGET,
        trust: { issuers: [agent.did], keys: { [agent.did]: await agent.signer.getPublicKeyMultikey() } },
        checks: { revocation: false },
        network: { fetchHosts: ['status.acme.com'], didResolution: true },
        rules: ALL,
      },
      { env: {} },
    );
    const g = new Guard(policy, {
      replayStore: new MemoryReplayStore(),
      didFetch: async (url: string) => {
        asked.push(url);
        throw new Error('not served');
      },
    });
    const d = await g.check(await agent.sign(intent()), call);
    expect(asked).toEqual([]);
    expect(d.allowed).toBe(true);
  });

  test.each([
    'http://status.acme.com/list',
    'https://user@status.acme.com/list',
    'https://user:secret@status.acme.com/list',
    'https://@status.acme.com/list',
    'https://status.acme.com\\@evil.example/list',
  ])('a status list URL %s is refused', async (url) => {
    // With hosts listed, and with none.
    for (const network of [{ fetchHosts: ['status.acme.com'] }, {}]) {
      const asked: string[] = [];
      const policy = policyFromObject(
        {
          version: 1,
          target: TARGET,
          trust: { allowAnyIssuer: true },
          checks: { revocation: false },
          network,
          rules: ALL,
        },
        { env: {} },
      );
      const g = new Guard(policy, {
        replayStore: new MemoryReplayStore(),
        statusFetch: async (u: string) => {
          asked.push(u);
          return {};
        },
      });
      const unusable: string[] = [];
      const fetcher = (g as unknown as { statusFetcher(tier: string, unusable: string[]): (u: string) => Promise<unknown> }).statusFetcher(
        'routine',
        unusable,
      );
      await expect(fetcher(url)).rejects.toThrow(/https/);
      expect(unusable).toEqual(['a status list URL is https with no user name or password']);
      expect(asked).toEqual([]);
    }
  });
});

test('the log says why a status list was not used', async () => {
  const jwk = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) as { x: string };
  const did = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')))}`;
  const signer = new Signer({ privateKey: jwk as never, did });
  const policy = policyFromObject(
    { version: 1, target: TARGET, trust: { issuers: [did] }, checks: { revocation: true }, rules: ALL },
    { env: {} },
  );
  const g = new Guard(policy, { replayStore: new MemoryReplayStore(), statusFetch: async () => ({}) });
  const entry = buildStatusListEntry({ statusListCredential: 'http://status.acme.com/list', statusListIndex: 1 });
  const unsigned = buildVouchCredential({ issuerDid: did, intent: intent(), validSeconds: 300, credentialStatus: entry as never });
  const signed = await signer.attachProof(unsigned as unknown as Record<string, unknown>);
  const refused = await g.check(JSON.stringify(signed), { action: 'read', resource: 'reports/q3' });
  expect(refused.reason).toBe('revocation status unavailable');
  expect(refused.note).toBe('a status list URL is https with no user name or password');
  expect(refused.detail).toBeUndefined();
});

test('the log blames a status list only for a refusal over a list', async () => {
  const jwk = generateKeyPairSync('ed25519').privateKey.export({ format: 'jwk' }) as { x: string };
  const did = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')))}`;
  const signer = new Signer({ privateKey: jwk as never, did });
  const policy = policyFromObject(
    { version: 1, target: TARGET, trust: { issuers: [did] }, checks: { revocation: true }, rules: ALL },
    { env: {} },
  );
  const [fresh, old] = ['https://status.acme.com/new', 'https://status.acme.com/old'];
  const entries = [fresh, old].map((url) => buildStatusListEntry({ statusListCredential: url, statusListIndex: 3 }));
  const published = new Map<string, unknown>();
  const statusFetch = async (url: string) => {
    if (!published.has(url)) throw new Error('no answer');
    return published.get(url) as Record<string, unknown>;
  };
  const publish = async (url: string, revoked: boolean, validFrom = new Date()) => {
    const list = new StatusList({ statusListId: url, statusPurpose: 'revocation' });
    if (revoked) list.revoke(3);
    const unsigned = buildStatusListCredential({ issuerDid: did, statusList: list, validFrom });
    published.set(url, await signer.attachProof(unsigned as unknown as Record<string, unknown>));
  };
  const decide = async (...credentialStatus: unknown[]) => {
    const g = new Guard(policy, { replayStore: new MemoryReplayStore(), statusFetch });
    const unsigned = buildVouchCredential({
      issuerDid: did,
      intent: intent(),
      validSeconds: 300,
      credentialStatus: credentialStatus as never,
    });
    const signed = await signer.attachProof(unsigned as unknown as Record<string, unknown>);
    const d = await g.check(JSON.stringify(signed), { action: 'read', resource: 'reports/q3' });
    expect(d.allowed).toBe(false);
    expect(d.detail).toBeUndefined();
    return [d.reason, d.note];
  };
  const unavailable = 'revocation status unavailable';
  expect(await decide(entries[0])).toEqual([unavailable, 'the status list could not be fetched']);
  await publish(old, false, new Date(Date.now() - 365 * 86400_000));
  expect(await decide(entries[1])).toEqual([unavailable, 'the status list is older than this tier accepts']);
  await publish(fresh, true);
  expect(await decide(...entries)).toEqual(['credential revoked', undefined]);
  // A list that is about another address.
  published.set(fresh, { ...(published.get(old) as object), validFrom: new Date().toISOString() });
  const unfit =
    'the status list does not fit this credential: it has expired, its signature is wrong, or it is another list';
  expect(await decide(entries[0])).toEqual([unavailable, unfit]);

  // Out of time: during the second fetch, and before it.
  await publish(fresh, false);
  await publish(old, false);
  const away = 'the status list could not be fetched';
  const silent = () => new Promise<never>(() => undefined);
  const late = (ms: number) => new Promise((done) => setTimeout(done, ms));
  const refused = async (network: object, options: object) => {
    const quick = policyFromObject(
      { version: 1, target: TARGET, trust: { issuers: [did] }, checks: { revocation: true }, rules: ALL, network },
      { env: {} },
    );
    const unsigned = buildVouchCredential({
      issuerDid: did,
      intent: intent(),
      validSeconds: 300,
      credentialStatus: entries as never,
    });
    const signed = await signer.attachProof(unsigned as unknown as Record<string, unknown>);
    const g = new Guard(quick, { replayStore: new MemoryReplayStore(), ...options });
    const d = await g.check(JSON.stringify(signed), { action: 'read', resource: 'reports/q3' });
    return [d.reason, d.note];
  };
  const second = async (url: string) => (url === fresh ? statusFetch(url) : silent());
  expect(await refused({ fetchBudget: '1s' }, { statusFetch: second })).toEqual([unavailable, away]);
  const lazy = async (url: string) => late(url === fresh ? 300 : 900).then(() => statusFetch(url));
  expect(await refused({ fetchBudget: '1s' }, { statusFetch: lazy })).toEqual([unavailable, away]);
  // Both lists came in time; the second is another one. The clock is no reason.
  const oneLate = async (url: string) => late(url === fresh ? 950 : 0).then(() => statusFetch(url));
  published.set(old, { ...(published.get(fresh) as object) });
  expect(await refused({ fetchBudget: '1s' }, { statusFetch: oneLate })).toEqual([unavailable, unfit]);
  // The first list takes all the time there is: the second is never asked for.
  const firstSlow = async (url: string) => late(url === fresh ? 1010 : 0).then(() => statusFetch(url));
  const busy = async (url: string) => {
    if (url === fresh) {
      const until = Date.now() + 1005;
      while (Date.now() < until);
    }
    return statusFetch(url);
  };
  expect(await refused({ fetchBudget: '1s' }, { statusFetch: firstSlow })).toEqual([unavailable, away]);
  expect(await refused({ fetchBudget: '1s' }, { statusFetch: busy })).toEqual([unavailable, away]);
  expect(await refused({ didResolution: false }, {})).toEqual([
    unavailable,
    'nothing fetches status lists here: give the guard a statusFetch function',
  ]);
});

test('an origin in the policy counts as a browser writes it', () => {
  const extension = `chrome-extension://${'a'.repeat(32)}`;
  const allowedOrigins = ['https://App.Example.com', 'https://app.example.com:443', 'http://a.example:80'];
  allowedOrigins.push('http://a.example:443', 'https://b.example:08443', extension);
  const policy = policyFromObject({ version: 1, network: { allowedOrigins } });
  expect(policy.network.allowedOrigins).toEqual([
    'https://app.example.com',
    'http://a.example',
    'http://a.example:443',
    'https://b.example:8443',
    extension,
  ]);
});
