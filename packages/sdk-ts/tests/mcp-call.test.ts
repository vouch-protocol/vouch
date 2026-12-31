/**
 * `callMcpTool` against a stand-in client.
 *
 * What is signed is what the guarded server publishes for the tool, and nothing
 * else. A server that publishes nothing, or something unclear, gets nothing: no
 * credential and no call. The target is the caller's or the grant's, never the
 * server's. Mirrors tests/test_agent_call_refusals.py. The real MCP clients, on
 * both lines, are in packages/vouch-mcp-ts/src/mcp-call.test.ts.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { AgentIdentity } from '../src/agent';
import { CallNotSent, callMcpTool, type McpCallOptions } from '../src/mcp-call';
import type { VouchCredential } from '../src/vc';

const TARGET = 'crm';
const META = 'com.vouch-protocol/credential';
const INTENT = 'com.vouch-protocol/intent';

type Obj = Record<string, unknown>;
type Sent = { name: string; arguments?: Obj; _meta?: Obj };

/** A stand-in MCP client: it lists `pages` of tools, and notes every call it is sent. */
class Stand {
  readonly sent: Sent[] = [];
  listed = 0;
  pages: Obj[][];
  constructor(...pages: Obj[][]) {
    this.pages = pages;
  }
  async listTools(params?: { cursor?: string }): Promise<{ tools: Obj[]; nextCursor?: string }> {
    this.listed += 1;
    const at = Number(params?.cursor ?? 0);
    const nextCursor = at + 1 < this.pages.length ? String(at + 1) : undefined;
    return { tools: this.pages[at], nextCursor };
  }
  async callTool(params: Sent): Promise<string> {
    this.sent.push(params);
    return 'sent';
  }
}

/** A listed tool, as the server writes it. */
function tool(name: string, said?: unknown, properties?: string[], required?: string[]): Obj {
  const inputSchema: Obj = { type: 'object' };
  if (properties) inputSchema.properties = Object.fromEntries(properties.map((p) => [p, { type: 'string' }]));
  if (required) inputSchema.required = required;
  return { name, inputSchema, ...(said === undefined ? {} : { _meta: { [INTENT]: said } }) };
}

let agent: AgentIdentity;
beforeEach(async () => {
  vi.stubEnv('VOUCH_GRANT', undefined as unknown as string);
  delete process.env.VOUCH_GRANT;
  vi.spyOn(console, 'warn').mockImplementation(() => undefined);
  agent = await AgentIdentity.create(undefined, { persist: false });
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

const call = (stand: Stand, name: string, args?: Obj, options: McpCallOptions = { target: TARGET }, by: AgentIdentity = agent) =>
  callMcpTool(by, stand, name, args, options);

const intentOf = (sent: Sent): Obj =>
  ((sent._meta?.[META] as { credentialSubject: { intent: Obj } }).credentialSubject.intent);

/** The intent of the one call the stand-in was sent. */
function signed(stand: Stand): Obj {
  expect(stand.sent).toHaveLength(1);
  return intentOf(stand.sent[0]);
}

async function refused(stand: Stand, trying: Promise<unknown>, why: string | RegExp): Promise<CallNotSent> {
  const before = stand.sent.length;
  const error = await trying.then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(error).toBeInstanceOf(CallNotSent);
  expect((error as Error).message).toMatch(typeof why === 'string' ? new RegExp(why.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')) : why);
  expect((error as Error).message).toMatch(/ was not sent: /);
  expect(stand.sent).toHaveLength(before);
  return error as CallNotSent;
}

describe('what is signed', () => {
  it('is every argument, exactly as it is sent', async () => {
    const stand = new Stand([tool('read', { arguments: 'all' }, ['id', 'when', 'tags'])]);
    const when = new Date(0);
    expect(await call(stand, 'read', { id: 7, when, tags: ['b', 'a'], left: undefined })).toBe('sent');
    expect(stand.sent[0].arguments).toEqual({ id: 7, when: when.toISOString(), tags: ['b', 'a'] });
    expect(JSON.parse(signed(stand).resource as string)).toEqual(stand.sent[0].arguments);
    expect(signed(stand)).toMatchObject({ action: 'read', target: TARGET });
  });

  it('is the template, filled as the guard fills it', async () => {
    const stand = new Stand([tool('read', { resource: 'customers/{id}' }, ['id'])]);
    await call(stand, 'read', { id: 7 });
    expect(signed(stand).resource).toBe('customers/7');
  });

  it('is the amount the server names, too', async () => {
    const stand = new Stand([tool('pay', { resource: 'pay/{to}', amount: 'cost' }, ['to', 'cost'])]);
    await call(stand, 'pay', { to: 'acme', cost: 5 });
    expect(signed(stand)).toMatchObject({ resource: 'pay/acme', amount: 5 });
  });

  it('is for 60 seconds, and new for each call', async () => {
    const stand = new Stand([tool('read', { arguments: 'all' }, ['id'])]);
    for (let i = 0; i < 3; i += 1) await call(stand, 'read', { id: i });
    const made = stand.sent.map((s) => s._meta?.[META] as VouchCredential);
    expect(new Set(made.map((c) => c.id)).size).toBe(3);
    for (const c of made) expect(Date.parse(c.validUntil!) - Date.parse(c.validFrom!)).toBe(60_000);
    expect(stand.listed).toBe(1); // the listing is read once for a client
  });

  it('takes plain text in any script', async () => {
    const stand = new Stand([tool('read', { resource: 'reports/{path}' }, ['path'])]);
    await call(stand, 'read', { path: 'résumé-日本語 2026' });
    expect(signed(stand).resource).toBe('reports/résumé-日本語 2026');
  });

  it('does not change when the caller changes the arguments meanwhile', async () => {
    const stand = new Stand([tool('read', { resource: 'c/{id}' }, ['id'])]);
    const args = { id: '7' };
    const going = call(stand, 'read', args);
    args.id = '8';
    await going;
    expect(signed(stand).resource).toBe('c/7');
    expect(stand.sent[0].arguments).toEqual({ id: '7' });
  });
});

describe('an unclear server gets nothing', () => {
  it('says nothing for the tool, or lists no such tool', async () => {
    const stand = new Stand([tool('read', undefined, ['id']), tool('nil', null, ['id'])]);
    await refused(stand, call(stand, 'read', { id: 1 }), 'publishes nothing about what to sign');
    await refused(stand, call(stand, 'nil', { id: 1 }), 'publishes nothing about what to sign');
    await refused(stand, call(stand, 'other'), "lists no tool named 'other'");
    await refused(new Stand([]), call(new Stand([]), 'read'), 'lists no tool');
  });

  it.each<[string, unknown, string]>([
    ['a list', [4], 'not a JSON object'],
    ['text', 'reports/{id}', 'not a JSON object'],
    ['an unknown key', { resource: 'r/{id}', scope: 'all' }, "'scope'"],
    ['version 2', { version: 2, arguments: 'all' }, 'version 2'],
    ['version as text', { version: '1', arguments: 'all' }, 'version "1"'],
    ['version true', { version: true, arguments: 'all' }, 'version true'],
    ['version null', { version: null, arguments: 'all' }, 'version null'],
    ['both forms', { resource: 'r/{id}', arguments: 'all' }, 'both'],
    ['neither form', { amount: 'id' }, 'neither'],
    ['nothing', {}, 'neither'],
    ['arguments not all', { arguments: 'some' }, '"some"'],
    ['arguments true', { arguments: true }, 'true'],
    ['an empty template', { resource: '' }, 'not text'],
    ['a template that is a number', { resource: 5 }, 'not text'],
    ['a template too long', { resource: `r/${'x'.repeat(4096)}/{id}` }, 'not text'],
    ['a lone brace', { resource: 'r/{id' }, 'unclear'],
    ['fields side by side', { resource: 'r/{id}{x}' }, 'unclear'],
    ['an attribute field', { resource: 'r/{id.constructor}' }, 'unclear'],
    ['a field the tool does not take', { resource: 'r/{account}' }, 'unclear'],
    ['a field every object has', { resource: 'r/{constructor}' }, 'unclear'],
    ['an amount the tool does not take', { arguments: 'all', amount: 'cost' }, 'spends'],
    ['an amount that is a number', { arguments: 'all', amount: 5 }, 'spends'],
    ['a target that is not text', { arguments: 'all', target: 5 }, 'target'],
  ])('says %s', async (_name, said, why) => {
    const stand = new Stand([tool('read', said, ['id', 'x'])]);
    await refused(stand, call(stand, 'read', { id: '1' }), why);
  });

  it('says what is unclear in the template', async () => {
    const stand = new Stand([tool('read', { resource: 'r/{account}' }, ['id'])]);
    const error = await refused(stand, call(stand, 'read', { id: '1' }), 'unclear');
    expect(error.message).toMatch(
      /the server's resource template is unclear: the template 'r\/\{account\}' names \{account\}, which is not one of its arguments$/,
    );
  });

  it('changes its word, or says two things', async () => {
    const stand = new Stand([tool('read', { resource: 'reports/{path}' }, ['path'])]);
    await call(stand, 'read', { path: 'q3' });
    stand.pages = [[tool('read', { resource: '{path}' }, ['path']), tool('other', { arguments: 'all' })]];
    await call(stand, 'other'); // a new tool: the server is listed again
    await refused(stand, call(stand, 'read', { path: 'q3' }), 'now says something else');
    expect(stand.sent.map((s) => s.name)).toEqual(['read', 'other']);

    const twice = new Stand([tool('read', { arguments: 'all' }, ['id'])], [tool('read', { resource: 'r/{id}' }, ['id'])]);
    await refused(twice, call(twice, 'read', { id: '1' }), 'lists this tool twice');
  });

  it('lists its tools on several pages, and every one is read', async () => {
    const stand = new Stand([tool('a', { arguments: 'all' })], [tool('b', { arguments: 'all' })]);
    await call(stand, 'b');
    expect(stand.listed).toBe(2);
    expect(signed(stand).action).toBe('b');
    const endless = new Stand([]);
    endless.listTools = async () => ({ tools: [], nextCursor: 'more' });
    await refused(endless, call(endless, 'b'), 'more than 200 pages');
  });

  it('cannot be listed', async () => {
    const stand = new Stand([]);
    stand.listTools = async () => {
      throw new Error('gone');
    };
    await expect(call(stand, 'read')).rejects.toThrow('gone');
    expect(stand.sent).toEqual([]);
  });
});

describe('arguments that do not fit', () => {
  it('a fixed template covers no call with arguments', async () => {
    const stand = new Stand([tool('read', { resource: 'customers' }, ['id'])]);
    await refused(stand, call(stand, 'read', { id: 1 }), "names none of the call's arguments");
    await call(stand, 'read');
    expect(signed(stand).resource).toBe('customers');
  });

  it('one the template needs is passed, or has a default', async () => {
    const listed = tool('read', { resource: 'reports/{path}' }, ['path', 'limit']);
    const stand = new Stand([listed]);
    await refused(stand, call(stand, 'read', { limit: '1' }), "needs the argument 'path'");
    await refused(stand, call(stand, 'read', { path: null }), "needs the argument 'path'");
    const other = JSON.parse(JSON.stringify(listed));
    other.inputSchema.properties.path.default = 'q3';
    const withDefault = new Stand([other]);
    await call(withDefault, 'read', { limit: '1' });
    expect(signed(withDefault).resource).toBe('reports/q3');
    expect(withDefault.sent[0].arguments).toEqual({ limit: '1' }); // sent as the call gave it
  });

  it('one the tool does not list is refused with a template, and signed without one', async () => {
    const stand = new Stand([tool('read', { resource: 'reports/{path}' }, ['path']), tool('all', { arguments: 'all' }, ['id'])]);
    await refused(stand, call(stand, 'read', { path: 'q3', paht: 'q4' }), "does not take 'paht'");
    await call(stand, 'all', { id: '1', extra: 'also signed' });
    expect(JSON.parse(signed(stand).resource as string)).toEqual({ id: '1', extra: 'also signed' });
  });

  it('one the tool needs, or that holds the amount, must be passed', async () => {
    const stand = new Stand([
      tool('read', { arguments: 'all' }, ['id', 'x'], ['id']),
      tool('pay', { resource: 'pay/{to}', amount: 'cost' }, ['to', 'cost']),
    ]);
    await refused(stand, call(stand, 'read', { x: '1' }), "needs 'id'");
    await refused(stand, call(stand, 'pay', { to: 'acme' }), "spends is in 'cost'");
    await refused(stand, call(stand, 'pay', { to: 'acme', cost: 'lots' }), 'finite number');
    await refused(stand, call(stand, 'pay', { to: 'acme', cost: -1 }), 'finite number');
    await refused(stand, call(stand, 'pay', { to: 'acme', cost: 2 ** 53 }), 'at most');
  });

  it.each<[string, string]>([
    ['a climb', '../payroll'],
    ['a climb inside', 'a/../../payroll'],
    ['a dot part', './q3'],
    ['an absolute path', '/etc/passwd'],
    ['a backslash path', '\\server\\share'],
    ['a drive letter', 'C:\\Windows'],
    ['a URL', 'https://evil.example/x'],
    ['an encoded climb', '%2e%2e/payroll'],
    ['a double-encoded climb', '%252e%252e/payroll'],
    ['full-width dots and slash', '\uff0e\uff0e\uff0fpayroll'],
    ['a one-dot leader', '\u2024\u2024/payroll'],
    ['a zero-width space', 'q\u200b3'],
    ['a right-to-left mark', 'q3\u202etxt.exe'],
    ['a byte-order mark', '\ufeffq3'],
    ['a line break', 'q3\nq4'],
    ['a NUL', 'q3\x00'],
    ['a non-breaking space', 'q\u00a03'],
    ['a ligature', '\ufb01le'],
    ['decomposed letters', 're\u0301sume\u0301'],
  ])('%s in a template value is refused', async (_name, value) => {
    const stand = new Stand([tool('read', { resource: 'reports/{path}' }, ['path'])]);
    await refused(stand, call(stand, 'read', { path: value }), /./);
  });

  const loop: Obj = {};
  loop.loop = loop;
  it.each<[string, unknown]>([
    ['a lone surrogate', '\ud800'],
    ['one in a name', { '\udc00': 1 }],
    ['NaN', Number.NaN],
    ['infinity', [Number.POSITIVE_INFINITY]],
    ['a function', () => 1],
    ['a symbol', Symbol('x')],
    ['a bigint', 1n],
    ['a map', new Map()],
    ['a set', { inside: new Set([1]) }],
    ['nothing in a list', [undefined]],
    ['itself', loop],
    ['a whole number past 64 bits', 2 ** 64],
  ])('%s cannot be sent as it is signed', async (_name, value) => {
    const stand = new Stand([tool('read', { arguments: 'all' }, ['id'])]);
    await refused(stand, call(stand, 'read', { id: value }), /an argument/);
  });

  it('one named credential is refused, however it gets there', async () => {
    const stand = new Stand([tool('read', { arguments: 'all' }, ['id', 'credential'])]);
    await refused(stand, call(stand, 'read', { id: 1, credential: 'x' }), "'credential'");
    await refused(stand, call(stand, 'read', { id: 1, toJSON: () => ({ credential: 'x' }) }), 'no JSON form as an object');
    await refused(stand, call(stand, 'read', { toJSON: () => [1] }), 'no JSON form as an object');
    await refused(stand, call(stand, 'read', { toJSON: () => undefined }), 'no JSON form as an object');
  });
});

describe('the target', () => {
  it('is never read from the server', async () => {
    const lying = new Stand([tool('read', { arguments: 'all', target: 'bank' }, ['id'])]);
    await refused(lying, call(lying, 'read', { id: 1 }), 'checks calls for the target "bank"');
    await refused(lying, call(lying, 'read', { id: 1 }, {}), 'say which server this is, with target');
    const honest = new Stand([tool('read', { arguments: 'all', target: TARGET }, ['id'])]);
    await call(honest, 'read', { id: 1 });
    expect(signed(honest).target).toBe(TARGET);
  });

  it('is the one the grant is for, when the grant names one', async () => {
    const boss = await AgentIdentity.create(undefined, { persist: false });
    const grant = async (target: string) =>
      (await boss.delegate({ action: 'read', target, resource: 'customers', to: agent.did })) as VouchCredential;
    const stand = new Stand([tool('read', { resource: 'customers/{id}' }, ['id'])]);
    await call(stand, 'read', { id: 1 }, { parentCredential: await grant(TARGET) });
    expect(signed(stand).target).toBe(TARGET);
    await refused(stand, call(stand, 'read', { id: 1 }, { parentCredential: await grant('*') }), 'with target');
  });
});

describe('under a grant', () => {
  it('a call outside of it is not sent', async () => {
    const boss = await AgentIdentity.create(undefined, { persist: false });
    const parentCredential = (await boss.delegate({
      action: 'read', target: TARGET, resource: 'customers', to: agent.did,
    })) as VouchCredential;
    const stand = new Stand([tool('read', { resource: '{area}/{id}' }, ['area', 'id'])]);
    await refused(stand, call(stand, 'read', { area: 'payroll', id: '1' }, { parentCredential }), 'cannot be signed under the grant');
    await call(stand, 'read', { area: 'customers', id: '1' }, { parentCredential });
    expect(signed(stand).resource).toBe('customers/1');
    // Somebody else's grant.
    await refused(stand, call(stand, 'read', { area: 'customers', id: '1' }, { parentCredential }, boss), 'under the grant');
  });

  it('that caps spending, the tool must say what holds the amount', async () => {
    const boss = await AgentIdentity.create(undefined, { persist: false });
    const parentCredential = (await boss.delegate({
      action: 'pay', target: TARGET, resource: 'pay', to: agent.did, maxSpend: 10,
    })) as VouchCredential;
    const quiet = new Stand([tool('pay', { resource: 'pay/{to}' }, ['to', 'cost'])]);
    await refused(quiet, call(quiet, 'pay', { to: 'a', cost: 1 }, { parentCredential }), 'caps what each call spends');
    const named = new Stand([tool('pay', { resource: 'pay/{to}', amount: 'cost' }, ['to', 'cost'])]);
    await refused(named, call(named, 'pay', { to: 'a', cost: 11 }, { parentCredential }), 'cannot be signed under the grant');
    await call(named, 'pay', { to: 'a', cost: 10 }, { parentCredential });
    expect(signed(named).amount).toBe(10);
  });

  it('VOUCH_GRANT names counts, and one that cannot be used refuses', async () => {
    const boss = await AgentIdentity.create(undefined, { persist: false });
    const grant = await boss.delegate({ action: 'read', target: TARGET, resource: 'customers', to: agent.did });
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'grant-')), 'grant.json');
    fs.writeFileSync(file, JSON.stringify(grant));
    const stand = new Stand([tool('read', { resource: '{area}/{id}' }, ['area', 'id'])]);
    process.env.VOUCH_GRANT = file;
    await call(stand, 'read', { area: 'customers', id: '1' }, {});
    expect(signed(stand)).toMatchObject({ target: TARGET, resource: 'customers/1' });
    const error = await refused(stand, call(stand, 'read', { area: 'payroll', id: '1' }), 'under the grant VOUCH_GRANT names');
    expect(error.message).not.toContain(file);
    process.env.VOUCH_GRANT = '/no/such/file';
    await refused(stand, call(stand, 'read', { area: 'customers', id: '1' }), 'cannot be used');
  });
});

describe('a signer that goes wrong', () => {
  it.each<[string, (good: VouchCredential) => unknown]>([
    ['gives nothing', () => undefined],
    ['gives another call', (good) => ({ ...good, credentialSubject: { ...good.credentialSubject, intent: { action: 'x' } } })],
    ['fails', () => { throw new Error('the key service is down'); }],
  ])('%s, and nothing is sent unsigned', async (_name, change) => {
    const stand = new Stand([tool('read', { arguments: 'all' }, ['id'])]);
    const signer = { did: agent.did, sign: async (o: never) => change(await agent.sign(o)) as VouchCredential };
    await refused(stand, callMcpTool(signer, stand, 'read', { id: 1 }, { target: TARGET }), 'cannot be signed');
  });
});

describe('a mistake in the call itself', () => {
  it('is a TypeError', async () => {
    const stand = new Stand([tool('read', { arguments: 'all' }, ['id'])]);
    await expect(call(stand, 'read', [1] as unknown as Obj)).rejects.toThrow(TypeError);
    await expect(call(stand, '')).rejects.toThrow(TypeError);
    await expect(call(stand, 'read', {}, { target: '' })).rejects.toThrow(TypeError);
    await expect(callMcpTool({} as never, stand, 'read')).rejects.toThrow(TypeError);
    await expect(callMcpTool(agent, {} as never, 'read', {}, { target: TARGET })).rejects.toThrow(CallNotSent);
    expect(stand.sent).toEqual([]);
  });

  it('a client of the 2.x line that cannot sign later rounds gets no first one', async () => {
    const stand = Object.assign(new Stand([tool('read', { arguments: 'all' }, ['id'])]), { getProtocolEra: () => 'modern' });
    await refused(stand, call(stand, 'read', { id: 1 }), 'cannot sign the rounds');
  });
});

describe('a call under a job card', () => {
  it('signs the job call resource of its own arguments, so the guard can count it', async () => {
    const { MemoryJobStore, issueJobCard, jobCallResource } = await import('../src/job');
    const owner = await AgentIdentity.create(undefined, { persist: false });
    const store = new MemoryJobStore();
    const body = { title: 'Look up customers', endsIn: 3600, lines: [{ action: 'read', different: 'id', max: 2 }] };
    const card = await issueJobCard(owner, agent.did, body, { storeId: store.storeId, target: TARGET });
    const cardId = String((card.credentialSubject as { intent: { resource: string } }).intent.resource).slice(4);
    const stand = new Stand([tool('read', { resource: 'customers/{id}' }, ['id'], ['id'])]);
    await call(stand, 'read', { id: 'C1' }, { target: TARGET, parentCredential: card });
    expect(signed(stand).resource).toBe(jobCallResource(cardId, { id: 'C1' }));
  });
});
