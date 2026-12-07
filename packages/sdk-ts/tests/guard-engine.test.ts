/**
 * The guard engine: one decision, in a fixed order, with fixed refusals.
 * Ported from the requireSigned / guardTools / guardMcp suites when the
 * guards became one engine (vouch/guard/_engine.py is the reference).
 */

import {
  Agent,
  Guard,
  MemoryReplayStore,
  PolicyError,
  REASONS,
  Refused,
  callResource,
  checkRequest,
  httpResource,
  policyFromObject,
  requireAll,
  requireGuard,
  statusFor,
} from '../src';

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
    expect(REASONS.length).toBe(23);
  });
});

describe('the decision', () => {
  test('a credential for exactly this call is accepted once', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const signed = await agent.sign(intent());
    expect((await g.check(signed, { action: 'read', resource: 'reports/q3' })).allowed).toBe(true);
    const again = await g.check(signed, { action: 'read', resource: 'reports/q3' });
    expect(again.reason).toBe('credential already used');
  });

  test('an untrusted issuer is refused before verifying or remembering anything', async () => {
    const trusted = await Agent.create(undefined, { persist: false });
    const stranger = await Agent.create(undefined, { persist: false });
    const { store, calls } = spyStore();
    const g = guard({ issuers: [trusted.did] }, {}, store);
    const d = await g.check(await stranger.sign(intent()), { action: 'read', resource: 'reports/q3' });
    expect([d.reason, d.detail]).toEqual(['untrusted issuer', stranger.did]);
    expect(calls).toEqual([]);
  });

  test('a refusal never uses the credential up', async () => {
    const agent = await Agent.create(undefined, { persist: false });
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
    const agent = await Agent.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const d = await g.check(await agent.sign(intent('write')), { action: 'read', resource: 'reports/q3' });
    expect(d.detail).toBe("intent.action is 'write', called 'read'");
    const t = await g.check(await agent.sign(intent('read', 'reports/q3', 'mail')), { action: 'read', resource: 'reports/q3' });
    expect(t.detail).toBe("intent.target is 'mail', this server is 'files'");
  });

  test('unreadable credentials get fixed details', async () => {
    const g = guard({ allowAnyIssuer: true });
    const call = { action: 'read', resource: 'reports/q3' };
    expect((await g.check(undefined, call)).reason).toBe('no credential');
    expect((await g.check('not json', call)).detail).toBe('not valid JSON');
    expect((await g.check('[1]', call)).detail).toBe('credential must be a JSON object');
    expect((await g.check('['.repeat(200) + ']'.repeat(200), call)).detail).toBe('nested too deeply');
    expect((await g.check({}, call)).detail).toBe('no issuer');
    expect((await g.check('x'.repeat(300_000), call)).detail).toBe('credential too large');
  });

  test('a forged signature from a trusted issuer does not verify', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const signed = (await agent.sign(intent())) as unknown as Record<string, Record<string, unknown>>;
    signed.proof.proofValue = 'z' + '1'.repeat(86);
    const d = await g.check(signed, { action: 'read', resource: 'reports/q3' });
    expect([d.reason, d.detail]).toEqual(['credential did not verify', 'signature, issuer binding, or validity window failed']);
  });

  test('a genuine credential gets the rules reason; a forged one only its verification failure', async () => {
    const agent = await Agent.create(undefined, { persist: false });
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
    const agent = await Agent.create(undefined, { persist: false });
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
      const agent = await Agent.create(domain, { persist: false });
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
      const agent = await Agent.create(domain, { persist: false });
      const d = await fenced([listed]).check(await agent.sign(intent()), call);
      // Offline here, so it does not verify; it is not stopped by fetchHosts.
      expect(d.note).not.toBe('host not in fetchHosts');
    }
  });
});

describe('trusted roots and chains', () => {
  test('a credential without a chain from a non-root is refused before verification', async () => {
    const root = await Agent.create(undefined, { persist: false });
    const other = await Agent.create(undefined, { persist: false });
    const { store, calls } = spyStore();
    const g = guard({ roots: [root.did], issuers: [other.did] }, {}, store);
    const d = await g.check(await other.sign(intent()), { action: 'read', resource: 'reports/q3' });
    expect([d.reason, d.detail]).toEqual(['credential did not verify', 'delegation chain required']);
    expect(calls).toEqual([]);
  });

  test('a root signing for itself is accepted', async () => {
    const root = await Agent.create(undefined, { persist: false });
    const g = guard({ roots: [root.did] });
    expect((await g.check(await root.sign(intent()), { action: 'read', resource: 'reports/q3' })).allowed).toBe(true);
  });

  test('an unlisted delegate whose chain starts at a root is accepted within its grant', async () => {
    const root = await Agent.create(undefined, { persist: false });
    const worker = await Agent.create(undefined, { persist: false });
    const grant = await root.delegate({ ...intent(), resource: 'reports', to: worker.did } as never);
    const child = await worker.sign({ ...intent(), parentCredential: grant } as never);
    const g = guard({ roots: [root.did] });
    expect((await g.check(child, { action: 'read', resource: 'reports/q3' })).allowed).toBe(true);
    const closed = guard({ roots: [root.did], acceptDelegates: false });
    const again = await worker.sign({ ...intent(), parentCredential: grant } as never);
    expect((await closed.check(again, { action: 'read', resource: 'reports/q3' })).reason).toBe('untrusted issuer');
  });

  test('a delegation grant is not a call credential', async () => {
    const root = await Agent.create(undefined, { persist: false });
    const worker = await Agent.create(undefined, { persist: false });
    const grant = await root.delegate({ ...intent(), to: worker.did } as never);
    const d = await guard({ issuers: [root.did] }).check(grant, { action: 'read', resource: 'reports/q3' });
    expect(d.detail).toBe('a delegation grant is not a call credential');
  });
});

describe('equivocation proofs and authority', () => {
  test('authority facts are asked only with a source, and a stale epoch refuses on the sensitive tier', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    const policy = policyFromObject(
      { version: 1, target: TARGET, trust: { issuers: [agent.did] }, checks: { revocation: false }, rules: ALL },
      { env: {} },
    );
    const g = new Guard(policy, {
      replayStore: new MemoryReplayStore(),
      authoritySource: () => ({ lastSeenEpoch: 6, voucherEpoch: 5 }),
    });
    const d = await g.check(await agent.sign(intent()), { action: 'read', resource: 'reports/q3', tier: 'sensitive' });
    expect(d.reason).toBe('authority not fresh');
    expect(d.note).toMatch(/authority_epoch_stale/);
    const routine = await g.check(await agent.sign(intent()), { action: 'read', resource: 'reports/q3' });
    expect(routine.allowed).toBe(true);
  });

  test('a voucher this engine cannot check is no live session', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const d = await g.check(await agent.sign(intent()), { action: 'read', resource: 'reports/q3', sessionVoucher: {} });
    expect(d.reason).toBe('no live session');
  });
});

describe('plain handlers', () => {
  test('requireGuard runs a handler only for a credential for exactly this call', async () => {
    const agent = await Agent.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const writeFile = requireGuard(g, async (args: { path: string }) => `wrote ${args.path}`, { action: 'write' });
    const signed = await agent.sign(intent('write', callResource({ path: '/x' })));
    expect(await writeFile({ path: '/x', credential: signed })).toBe('wrote /x');
    await expect(writeFile({ path: '/x' })).rejects.toBeInstanceOf(Refused);
    const other = await agent.sign(intent('write', callResource({ path: '/y' })));
    await expect(writeFile({ path: '/x', credential: other })).rejects.toThrow(/does not match request/);
  });

  test('requireAll shares one guard, so a credential is accepted once across handlers', async () => {
    const agent = await Agent.create(undefined, { persist: false });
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
    const agent = await Agent.create(undefined, { persist: false });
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
  });
});

describe('release 4.0 review', () => {
  test('a window a few nanoseconds over maxLifetime is refused, never accepted twice', async () => {
    const agent = await Agent.create(undefined, { persist: false });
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
    const agent = await Agent.create(undefined, { persist: false });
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
    const agent = await Agent.create(undefined, { persist: false });
    const g = guard({ issuers: [agent.did] });
    const forGet = JSON.stringify(await agent.sign(intent('items', httpResource('GET', 'https://api.example/items'))));
    const asDelete = await checkRequest(g, new Request('https://api.example/items', { method: 'DELETE', headers: { 'Vouch-Credential': forGet } }), { action: 'items' });
    expect(statusFor(asDelete)).toBe(403);
    const ok = await checkRequest(g, new Request('https://api.example/items', { method: 'GET', headers: { 'Vouch-Credential': forGet } }), { action: 'items' });
    expect(ok.allowed).toBe(true);
  });

  test('PATCH and DELETE with a body bind the body', async () => {
    const agent = await Agent.create(undefined, { persist: false });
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
    const agent = await Agent.create(undefined, { persist: false });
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
    const agent = await Agent.create('unlisted.example', { persist: false });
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
  ])('a status list URL %s is refused', async (url) => {
    const asked: string[] = [];
    const policy = policyFromObject(
      {
        version: 1,
        target: TARGET,
        trust: { allowAnyIssuer: true },
        checks: { revocation: false },
        network: { fetchHosts: ['status.acme.com'] },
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
    const fetcher = (g as unknown as { statusFetcher(tier: string): (u: string) => Promise<unknown> }).statusFetcher(
      'routine',
    );
    await expect(fetcher(url)).rejects.toThrow(/https/);
    expect(asked).toEqual([]);
  });
});
