/**
 * `amount`: a spending cap (`maxSpend`) in a caller's grant holds for what a
 * call really spends. The cases of tests/test_guard_http.py and
 * tests/test_guard_function.py.
 */
import { beforeEach, describe, expect, it, vi, type MockInstance } from 'vitest';

import { AgentIdentity, Guard, MemoryReplayStore, checkRequest, policyFromObject, requireGuard } from '../src/index';

let log: MockInstance;
beforeEach(() => {
  log = vi.spyOn(console, 'error').mockImplementation(() => undefined);
});
const logged = () => log.mock.calls.map(([line]) => String(line));

async function payers() {
  const company = await AgentIdentity.create(undefined, { persist: false });
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const grant = await company.sign({
    intent: { action: 'pay', target: 'api', resource: 'pay', delegatee: agent.did, policy: { maxSpend: 100 } },
    validSeconds: 600,
  });
  const guard = new Guard(
    policyFromObject(
      {
        version: 1,
        target: 'api',
        trust: { roots: [company.did] },
        checks: { revocation: false },
        rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
      },
      { env: {} },
    ),
    { replayStore: new MemoryReplayStore() },
  );
  const signed = (amount: number) =>
    agent.sign({ intent: { action: 'pay', target: 'api', resource: 'pay/bob', amount }, parentCredential: grant });
  return { guard, signed };
}

describe('requireGuard', () => {
  it('holds the cap to what a call spends', async () => {
    const { guard, signed } = await payers();
    const ran: unknown[] = [];
    const body = async (args: Record<string, unknown>) => ran.push(args.amount);
    const pay = requireGuard(guard, body, { action: 'pay', resource: 'pay/{to}', amount: 'amount' });
    await pay({ to: 'bob', amount: 5, credential: await signed(5) });
    for (const amount of [5000, '5', undefined, Number.NaN]) {
      await expect(pay({ to: 'bob', amount, credential: await signed(5) })).rejects.toThrow('amount');
    }
    const doubled = requireGuard(guard, body, { action: 'pay', resource: 'pay/{to}', amount: (a) => (a.amount as number) * 2 });
    await doubled({ to: 'bob', amount: 5, credential: await signed(10) });
    expect(ran).toEqual([5, 5]);
    expect(logged().join()).not.toContain('a grant caps what');

    const open = requireGuard(guard, body, { action: 'pay', resource: 'pay/{to}' });
    await open({ to: 'bob', amount: 5000, credential: await signed(5) });
    await open({ to: 'bob', amount: 5000, credential: await signed(5) });
    expect(logged().filter((line) => line.includes('a grant caps what pay may spend'))).toHaveLength(1);
    for (const bad of [5, '', null] as any[]) expect(() => requireGuard(guard, body, { amount: bad })).toThrow('amount');
  });
});

describe('checkRequest', () => {
  it('holds the cap to the body member or route parameter it names', async () => {
    const { guard, signed } = await payers();
    const send = async (stated: number, body: string, params: Record<string, unknown> = {}) => {
      const request = new Request('https://api.example/pay/bob', {
        method: 'POST',
        body,
        headers: { 'Vouch-Credential': JSON.stringify(await signed(stated)) },
      });
      const decision = await checkRequest(guard, request, {
        action: 'pay',
        resource: 'pay/bob',
        amount: 'total' in params ? 'total' : 'body:total',
        params,
      });
      expect(await request.text()).toBe(body); // the handler can still read it
      return decision.allowed ? true : decision.detail;
    };
    expect(await send(5, '{"total": 5}')).toBe(true);
    for (const body of ['{"total": 5000}', '{"total": "5"}', '{}', '[]', 'x', '', '{"total":5,"total":5000}', '{"__proto__":{"total":5}}']) {
      expect(await send(5, body), body).toContain('amount');
    }
    expect(await send(5, '', { total: '5' })).toBe(true);
    for (const total of ['5000', 'much', '5e0', '']) expect(await send(5, '{"total": 5}', { total }), total).toContain('amount');
    expect(logged().filter((line) => line.includes("covers its resource and not the request's body"))).toHaveLength(1);
    const request = new Request('https://api.example/pay/bob');
    for (const bad of [5, '', 'query:', 'body:', () => 5] as any[]) {
      await expect(checkRequest(guard, request, { action: 'pay', amount: bad })).rejects.toThrow('amount');
    }
  });

  it('reads an amount only where the handler reads it', async () => {
    const { guard, signed } = await payers();
    const send = async (amount: string, query: string, body?: string, type?: string, method = 'POST', params?: Record<string, unknown>) => {
      const headers: Record<string, string> = { 'Vouch-Credential': JSON.stringify(await signed(5)) };
      if (type !== undefined) headers['Content-Type'] = type;
      const request = new Request(`https://api.example/pay/bob${query}`, { method, body, headers });
      return (await checkRequest(guard, request, { action: 'pay', resource: 'pay/bob', amount, params })).allowed;
    };
    // The body, for a POST. A handler whose total has a default of its own would
    // spend that when the small amount is said somewhere else.
    expect(await send('body:total', '', '{"total":5}', 'application/vnd.bank+json; charset=utf-8')).toBe(true);
    for (const body of ['{}', '[]', '{"note":"x"}', undefined, '{"total":5}', '{"total":5000}']) {
      for (const query of ['?total=5', '?total[]=5', '?total=5000']) {
        expect(await send('body:total', query, body, 'application/json'), `${query} ${body}`).toBe(false);
      }
    }
    expect(logged().filter((line) => line.includes("write amount: 'query:total'"))).toHaveLength(1);
    // One text that is JSON to this and a form to the handler.
    const both = '{"total":5,"a":"&total=5000&"}';
    for (const type of ['application/x-www-form-urlencoded', 'multipart/form-data; boundary=x', 'text/yaml']) {
      expect(await send('body:total', '', both, type), type).toBe(false);
    }
    // A plain name is the route parameter of that name, or else a member of the JSON body.
    expect(await send('total', '', '{"total":5}', 'application/json')).toBe(true);
    expect(await send('total', '?page=2', '{"total":5}', 'application/json', 'POST', { to: 'bob' })).toBe(true);
    for (const params of [{ Total: '1000' }, { total: '5' }, { total: '' }, { total: undefined }, { total: null }]) {
      expect(await send('total', '', '{"total":5}', 'application/json', 'POST', params), JSON.stringify(params)).toBe(false);
    }
    expect(await send('total', '?total=5', '{"total":5}', 'application/json')).toBe(false);
    expect(await send('total', '', '{"totl":5}', 'application/json')).toBe(false);
    expect(await send('path:total', '', '{"total":5}', 'application/json')).toBe(false);
    expect(await send('path:total', '', undefined, undefined, 'POST', { total: '5' })).toBe(true);
    // The query, when the owner says so, or for a plain name on a GET, which carries no body.
    const asked: [string, boolean][] = [
      ['?total=5', true],
      ['?total=5&note=x', true],
      ['?total=5000', false],
      ['?total=5&total=5000', false],
      ['?total=5&total=5', false],
      ['?total[]=5000&total=5', false],
      ['?total[]=5', false],
      ['?total=', false],
      ['?total=5e3', false],
      ['?total=+5', false],
      ['?Total=5', false],
      ['', false],
    ];
    for (const [query, allowed] of asked) {
      expect(await send('query:total', query), query).toBe(allowed);
      expect(await send('query:total', query, '{"note":5}', 'application/json'), query).toBe(allowed);
      expect(await send('query:total', query, 'pay {"total":1}', 'text/plain'), query).toBe(allowed);
      expect(await send('query:total', query, undefined, undefined, 'GET'), query).toBe(allowed);
      expect(await send('total', query, undefined, undefined, 'GET'), query).toBe(allowed);
      expect(await send('total', query, undefined, undefined, 'DELETE'), query).toBe(false);
      expect(await send('total', query), query).toBe(false);
    }
    // Many readers take a name in other letter case for the same one.
    for (const other of ['Total', 'TOTAL', '\\u0054otal']) {
      expect(await send('body:total', '', `{"total":5,"${other}":1000}`, 'application/json'), other).toBe(false);
      expect(await send('query:total', '?total=5', `{"${other}":1000}`, 'application/json'), other).toBe(false);
    }
    expect(await send('total', '', undefined, undefined, 'POST', { total: '5', Total: '6' })).toBe(false);
    // A form beside an amount in the URL.
    const form = 'application/x-www-form-urlencoded';
    expect(await send('query:total', '?total=5', 'note=x', form)).toBe(true);
    expect(await send('query:total', '?total=5', 'note=x&Total=1000', form)).toBe(false);
    // Said in a second place too: nobody can tell which one the handler spends.
    for (const body of ['{"total":5}', '{"total":5000}', ' {"total":null}', '{"a":1,"a":2}', '{"total":5000', '\0{']) {
      for (const type of ['application/json', 'text/plain', undefined]) {
        expect(await send('query:total', '?total=5', body, type), body).toBe(false);
        expect(await send('total', '', body, type, 'POST', { total: '5' }), body).toBe(false);
      }
    }
    expect(await send('total', '', '{"note":"x"}', 'application/json', 'POST', { total: '5' })).toBe(true);
    expect(await send('total', '?total=5', undefined, undefined, 'POST', { total: '5' })).toBe(false);
  });

  it('tells the owner once where it reads a plain name, and what to write', async () => {
    const { guard, signed } = await payers();
    const send = async (amount: string, method: string, target: string, body?: string, params?: Record<string, unknown>) => {
      const headers = { 'content-type': 'application/json', 'Vouch-Credential': JSON.stringify(await signed(5)) };
      const request = new Request(`https://api.example${target}`, { method, headers, body });
      const decision = await checkRequest(guard, request, { action: 'pay', resource: 'pay/bob', amount, params });
      expect(decision.allowed).toBe(true);
    };
    for (let i = 0; i < 2; i++) {
      await send('query:cost', 'GET', '/pay?cost=5');
      await send('body:cost', 'POST', '/pay', '{"cost":5}');
      await send('cost', 'POST', '/pay/5', undefined, { cost: '5' });
    }
    const said = () => logged().filter((line) => line.includes('the guard reads cost for pay'));
    expect(said()).toEqual([]);
    for (let i = 0; i < 2; i++) {
      await send('cost', 'GET', '/pay?cost=5');
      await send('cost', 'POST', '/pay', '{"cost":5}');
    }
    const [inQuery, inBody] = said();
    expect(said()).toHaveLength(2);
    expect(inQuery).toContain("from the query, because a plain name does not say where it is. If the handler reads it there, write amount: 'query:cost'. If not, write amount: 'body:cost' or amount: 'path:cost'");
    expect(inBody).toContain("from the JSON body, because a plain name does not say where it is. If the handler reads it there, write amount: 'body:cost'. If not, write amount: 'query:cost' or amount: 'path:cost'");
  });

  it('tells the owner where it looked for a plain name, and how to say the place', async () => {
    const { guard, signed } = await payers();
    const send = async (target: string, params?: Record<string, unknown>, method = 'POST') => {
      const headers = { 'Vouch-Credential': JSON.stringify(await signed(5)) };
      const request = new Request(`https://api.example${target}`, { method, headers });
      const decision = await checkRequest(guard, request, { action: 'pay', resource: 'pay/bob', amount: 'price', params });
      expect(decision.allowed).toBe(false);
      expect(decision.help).toContain('path:total, query:total or body:total');
      return logged().filter((line) => line.includes('a request for pay does not say price'));
    };
    // The route's parameters did not come, and the handler reads the query. An honest request is refused too.
    expect((await send('/pay/5')).join()).toContain('in params (none came), then in the JSON body');
    expect((await send('/pay/bob?price=5', { to: 'bob' })).join()).toContain('in params (to), then in the JSON body');
    expect((await send('/pay/5', undefined, 'GET')).join()).toContain('in params (none came), then in the query');
    const said = await send('/pay/5', undefined, 'GET');
    expect(said).toHaveLength(3); // each said once
    for (const place of ['path', 'query', 'body']) expect(said[0]).toContain(`amount: '${place}:price'`);
  });

  it('leaves an upload to the handler, whatever its size, when its owner says it has no amount', async () => {
    const { guard, signed } = await payers();
    const upload = async (type: string) =>
      new Request('https://api.example/pay/bob/5', {
        method: 'PUT',
        body: new Uint8Array(1 << 20),
        headers: { 'content-type': type, 'Vouch-Credential': JSON.stringify(await signed(5)) },
      });
    const options = { action: 'pay', resource: 'pay/bob', amount: 'total', params: { total: '5' } };
    const own = { ...options, bodyHasNoAmount: true };
    expect(await checkRequest(guard, await upload('application/octet-stream'), own)).toMatchObject({ allowed: true });
    expect(await checkRequest(guard, await upload('application/octet-stream'), options)).toMatchObject({
      allowed: false,
      detail: 'the guard cannot look for the amount in a body of this type',
      help: expect.stringContaining('bodyHasNoAmount'),
    });
    expect(await checkRequest(guard, await upload('application/json'), options)).toMatchObject({ reason: 'request body too large' });
    const none = { ...options, params: null as unknown as undefined };
    expect((await checkRequest(guard, await upload('application/octet-stream'), none)).allowed).toBe(false);
  });

  it('takes an amount in the URL after something read the body, when its owner says the body has none', async () => {
    const { guard, signed } = await payers();
    const read = async (url: string) => {
      const request = new Request(`https://api.example${url}`, {
        method: 'POST',
        body: '{"note":"x"}',
        headers: { 'content-type': 'application/json', 'Vouch-Credential': JSON.stringify(await signed(5)) },
      });
      await request.json();
      return request;
    };
    const options = { action: 'pay', resource: 'pay/bob', amount: 'total' };
    const inPath = { ...options, params: { total: '5' } };
    const inQuery = { ...options, amount: 'query:total' };
    expect(await checkRequest(guard, await read('/pay/5'), inPath)).toMatchObject({ allowed: false });
    expect(await checkRequest(guard, await read('/pay?total=5'), inQuery)).toMatchObject({ allowed: false });
    expect(logged().join()).toContain('so it is refused. Call checkRequest first, or set bodyHasNoAmount: true');
    expect(await checkRequest(guard, await read('/pay/5'), { ...inPath, bodyHasNoAmount: true })).toMatchObject({ allowed: true });
    expect(await checkRequest(guard, await read('/pay?total=5'), { ...inQuery, bodyHasNoAmount: true })).toMatchObject({ allowed: true });
    await expect(checkRequest(guard, await read('/pay'), { ...options, amount: 'body:total' })).rejects.toThrow("'pay': the request's body was read before");
    await expect(checkRequest(guard, await read('/pay'), { action: 'pay' })).rejects.toThrow('Call checkRequest before');
  });

  it('says once in its log that a form is not read', async () => {
    const { guard, signed } = await payers();
    for (let i = 0; i < 2; i++) {
      const request = new Request('https://api.example/give', {
        method: 'POST',
        body: new URLSearchParams({ total: '5' }),
        headers: { 'Vouch-Credential': JSON.stringify(await signed(5)) },
      });
      const decision = await checkRequest(guard, request, { action: 'give', resource: 'pay/bob', amount: 'body:total' });
      expect(decision.allowed).toBe(false);
    }
    expect(logged().filter((line) => line.includes('a request for give is a form'))).toHaveLength(1);
  });

  it('says when params is still a promise', async () => {
    const { guard } = await payers();
    const request = new Request('https://api.example/pay/bob/5', { method: 'POST' });
    const params = Promise.resolve({ total: '5' }) as unknown as Record<string, string>;
    await expect(checkRequest(guard, request, { action: 'pay', resource: 'pay/bob', amount: 'total', params })).rejects.toThrow('await params');
    await expect(checkRequest(guard, request, { action: 'pay', resource: 'pay/{total}', params })).rejects.toThrow('await params');
  });

  it('refuses a body over the limit', async () => {
    const { guard, signed } = await payers();
    const request = new Request('https://api.example/pay/bob', {
      method: 'POST',
      body: 'x'.repeat(guard.policy.credential.maxBytes + 1),
      headers: { 'Vouch-Credential': JSON.stringify(await signed(5)) },
    });
    const decision = await checkRequest(guard, request, { action: 'pay', resource: 'pay/bob', amount: 'body:total' });
    expect(decision).toMatchObject({ allowed: false, reason: 'request body too large' });
  });
});

it('signing takes the amount by name, as it takes the resource', async () => {
  const company = await AgentIdentity.create(undefined, { persist: false });
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const grant = await company.delegate({ action: 'pay', target: 'api', resource: 'pay', to: agent.did, maxSpend: 100 });
  expect(grant.credentialSubject.intent.policy).toEqual({ maxSpend: 100 });
  for (const maxSpend of [-1, Number.NaN, Infinity, '100' as unknown as number]) {
    await expect(company.delegate({ action: 'pay', target: 'api', resource: 'pay', maxSpend })).rejects.toThrow('maxSpend');
  }
  const named = { action: 'pay', target: 'api', resource: 'pay/bob', parentCredential: grant };
  for (const amount of [0, 5]) {
    expect((await agent.sign({ ...named, amount })).credentialSubject.intent.amount).toBe(amount);
  }
  await expect(agent.sign({ ...named, amount: 101 })).rejects.toThrow(
    'this spends 101, and the parent grant allows at most 100 (maxSpend)',
  );
  await expect(agent.sign(named)).rejects.toThrow('must state what it spends');
});

it('the log always keeps the reason a call was refused for', async () => {
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const lines: string[] = [];
  const guard = new Guard(
    policyFromObject(
      {
        version: 1,
        target: 'api',
        trust: { issuers: [agent.did] },
        checks: { revocation: false },
        rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
      },
      { env: {} },
    ),
    { replayStore: new MemoryReplayStore(), log: (line: string) => lines.push(line) },
  );
  const read = requireGuard(guard, async () => 'read', { action: 'read', resource: 'reports/{path}' });
  for (const path of ['../../etc/passwd', '/etc/passwd', 'https://other.example/x']) {
    lines.length = 0;
    const credential = await agent.sign({ action: 'read', target: 'api', resource: `reports/${path}` });
    await expect(read({ path, credential })).rejects.toThrow();
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain(
      'credential does not match request (an argument does not fit the resource template: {path} ',
    );
    expect(lines[0]).toMatch(/\[TemplateError\]$/);
    expect(lines[0]).not.toMatch(/unprintable|passwd|other\.example/);
  }
});
