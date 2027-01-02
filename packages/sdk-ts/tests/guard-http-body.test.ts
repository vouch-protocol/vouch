/**
 * A web request that carries its credential in its JSON body, in the member
 * `vouchProtocol`, where no web server's header limit applies. The shared
 * bodies are test-vectors/http-body. Mirrors tests/test_guard_http_body.py.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';

import { beforeEach, describe, expect, it, vi } from 'vitest';

import { ruleCall } from '../src/core';
import { httpResource } from '../src/guard';
import { AgentIdentity, Guard, MemoryReplayStore, checkRequest, policyFromObject, statusFor } from '../src/index';

interface Case {
  name: string;
  body: string;
  expect: { proofs?: Record<string, unknown> | null; rest?: string; resource?: string; problem?: string };
}
const VECTOR = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'http-body', 'vector.json'), 'utf8'),
) as { url: string; cases: Case[] };
const URL_ = 'https://api.example/charge';
const TWO = 'the request carries vouchProtocol in its body and a Vouch Protocol header too: send one of them';

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});

async function shop(credential: Record<string, unknown> = {}) {
  const agent = await AgentIdentity.create(undefined, { persist: false });
  const guard = new Guard(
    policyFromObject(
      {
        version: 1,
        target: 'api',
        trust: { issuers: [agent.did] },
        checks: { revocation: false },
        rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
        credential,
      },
      { env: {} },
    ),
    { replayStore: new MemoryReplayStore() },
  );
  const sign = (resource: string) => agent.sign({ action: 'charge', target: 'api', resource });
  const forBody = (body: Record<string, unknown>) => sign(httpResource('POST', URL_, body));
  return { guard, sign, forBody };
}

function post(body: unknown, headers: Record<string, string> = {}): Request {
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  return new Request(URL_, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(text)), ...headers },
    body: text,
  });
}

describe('the shared bodies', () => {
  it.each(VECTOR.cases.map((c) => [c.name, c] as const))('%s', (_name, c) => {
    const { resource, ...said } = c.expect;
    expect(ruleCall('policyRules', { fn: 'bodyProofs', body: c.body })).toEqual(said);
    if (resource !== undefined) {
      expect(httpResource('POST', VECTOR.url, new TextEncoder().encode(said.rest))).toBe(resource);
    }
  });
});

describe('a credential in the body', () => {
  it('is taken once, and the handler gets the body as it was sent', async () => {
    const { guard, forBody } = await shop();
    const body = { amount: 5, to: 'é' };
    const sent = { vouchProtocol: { credential: await forBody(body) }, ...body };
    const request = post(sent);
    expect((await checkRequest(guard, request, { action: 'charge' })).allowed).toBe(true);
    expect(await request.json()).toEqual(sent);
    expect((await checkRequest(guard, post(sent), { action: 'charge' })).reason).toBe('credential already used');
  });

  it('covers every other member', async () => {
    const { guard, forBody, sign } = await shop();
    const vouchProtocol = { credential: await forBody({ amount: 5 }) };
    for (const body of [{ amount: 6 }, { amount: 5, to: 'me' }, {}, { amount: '5' }]) {
      const decision = await checkRequest(guard, post({ vouchProtocol, ...body }), { action: 'charge' });
      expect(decision.reason).toBe('credential does not match request');
    }
    const plain = await sign(httpResource('POST', URL_, new TextEncoder().encode('{"amount": 5}')));
    const decision = await checkRequest(guard, post({ vouchProtocol: { credential: plain }, amount: 5 }), { action: 'charge' });
    expect(decision.reason).toBe('credential does not match request');
  });

  it('is refused beside a header', async () => {
    const { guard, forBody } = await shop();
    const body = { amount: 5 };
    for (const name of ['Vouch-Credential', 'Vouch-Live-Pass', 'vouch-session-proof']) {
      for (const held of [{ credential: await forBody(body) }, {}]) {
        for (const value of [JSON.stringify(await forBody(body)), '', 'x']) {
          const decision = await checkRequest(guard, post({ ...body, vouchProtocol: held }, { [name]: value }), { action: 'charge' });
          expect([decision.allowed, decision.reason, decision.detail]).toEqual([false, 'credential not readable', TWO]);
          expect(statusFor(decision)).toBe(401);
        }
      }
    }
  });

  it('is refused when it cannot be used', async () => {
    const { guard, forBody } = await shop();
    const text = JSON.stringify(await forBody({ amount: 5 }));
    for (const held of [text, `[${text}]`, 'null', `{"credential": ${JSON.stringify(text)}}`]) {
      const decision = await checkRequest(guard, post(`{"amount": 5, "vouchProtocol": ${held.startsWith('{"@') ? JSON.stringify(held) : held}}`), { action: 'charge' });
      expect(decision.reason).toBe('credential not readable');
    }
    const twice = await checkRequest(guard, post(`{"amount": 5, "amount": 6, "vouchProtocol": {"credential": ${text}}}`), { action: 'charge' });
    expect(twice.reason).toBe('credential not readable');
    const none = await checkRequest(guard, post({ amount: 5, vouchProtocol: {} }), { action: 'charge' });
    expect(none.reason).toBe('no credential');
  });

  it('counts toward the body limit', async () => {
    const { guard, forBody } = await shop({ maxBytes: 4096 });
    const body = { note: 'x'.repeat(3000) };
    const sent = { vouchProtocol: { credential: await forBody(body) }, ...body };
    for (const request of [post(sent), new Request(URL_, { method: 'POST', body: JSON.stringify(sent) })]) {
      const decision = await checkRequest(guard, request, { action: 'charge' });
      expect([decision.reason, statusFor(decision)]).toEqual(['request body too large', 413]);
    }
  });

  const UNREAD = 'the guard does not look for a credential in the body on this route';
  const NOT_JSON = 'this route also takes a credential from the body, so the body must be plain JSON in UTF-8';
  const OWN = [
    ['resource', { action: 'charge', resource: 'files' }, 'files'],
    ['bindBody', { action: 'charge', bindBody: false }, `POST ${URL_}`],
  ] as const;

  for (const [option, route, name] of OWN) {
    for (const kind of ['application/json', 'text/plain', 'image/png']) {
      it(`is left alone in ${kind} on a route with ${option}, unless the route takes one there`, async () => {
        const { guard, sign } = await shop();
        const sent = async () => ({ amount: 5, vouchProtocol: { credential: await sign(name) } });
        const type = { 'content-type': kind };
        const header = async () => ({ ...type, 'Vouch-Credential': JSON.stringify(await sign(name)) });
        const none = await checkRequest(guard, post(await sent(), type), route);
        expect([none.reason, none.detail, statusFor(none)]).toEqual(['no credential', UNREAD, 401]);
        expect(none.help).toContain('does not take one from the body');
        const alone = await checkRequest(guard, post(await sent(), await header()), route);
        expect([alone.allowed, alone.lookedInBody]).toEqual([true, false]);
        expect(Object.keys(alone)).not.toContain('lookedInBody');

        const looks = { ...route, bodyCredential: true };
        const taken = await checkRequest(guard, post(await sent(), type), looks);
        expect([taken.allowed, taken.lookedInBody]).toEqual([true, true]);
        expect((await checkRequest(guard, post(await sent(), await header()), looks)).detail).toBe(TWO);
      });
    }
  }

  it('is not taken from a body the guard cannot read whole', async () => {
    const { guard, sign } = await shop({ maxBytes: 8192 });
    const looks = { action: 'charge', resource: 'files', bodyCredential: true };
    const send = async (body: BodyInit | undefined, more: Record<string, string> = {}, method = 'POST') => {
      const headers = { 'Vouch-Credential': JSON.stringify(await sign('files')), ...more };
      return checkRequest(guard, new Request(URL_, { method, headers, body }), looks);
    };
    expect((await send('{}', { 'content-encoding': 'gzip' })).detail).toBe(NOT_JSON);
    for (const body of ['a=1', '{', '\ufeff{}', new Uint8Array([0xff])]) {
      expect((await send(body)).detail).toBe(NOT_JSON);
    }
    expect((await send('{"vouchprotocol": {"credential": {}}}')).reason).toBe('credential not readable');
    expect((await send('x'.repeat(9000))).reason).toBe('request body too large');
    expect((await send('{}', {}, 'OPTIONS')).detail).toBe('a request with this method must be sent without a body');
    for (const body of [undefined, '{"a": 1}', '[1]']) expect((await send(body)).allowed).toBe(true);
    expect((await send(undefined, {}, 'GET')).allowed).toBe(true);
  });

  it('leaves an upload alone', async () => {
    const { guard, sign } = await shop({ maxBytes: 8192 });
    const options = { action: 'charge', resource: 'files' };
    const big = 'x'.repeat(20_000);
    for (const [body, kind] of [[{ big }, 'application/json'], [big, 'image/png']] as const) {
      const header = { 'content-type': kind, 'Vouch-Credential': JSON.stringify(await sign('files')) };
      expect((await checkRequest(guard, post(body, header), options)).allowed).toBe(true);
      expect((await checkRequest(guard, post(body, { 'content-type': kind }), options)).detail).toBe(UNREAD);
    }
  });

  it.each([['one proof', { b: 2 }], ['two proofs', [{ b: 2 }, { c: 3 }]]])('brings the live pass and the session proof along: %s', async (_name, sessionProof) => {
    const { guard, forBody } = await shop();
    const check = vi.spyOn(guard, 'check');
    const held = { credential: await forBody({}), livePass: { a: 1 }, sessionProof };
    const decision = await checkRequest(guard, post({ vouchProtocol: held }), { action: 'charge' });
    // The guard reads that pass, and it is none.
    expect(decision.reason).toBe('no live session');
    expect(check.mock.calls[0][1]).toMatchObject({ livePass: { a: 1 }, sessionProof });
  });
});

it('the resource of an object leaves the member out', () => {
  const body = { b: 1.5, a: [1, 'é'] };
  const signed = httpResource('POST', URL_, body);
  expect(signed).toBe(httpResource('POST', URL_, new TextEncoder().encode('{"a":[1,"é"],"b":1.5}')));
  expect(signed).toBe(httpResource('POST', URL_, { ...body, vouchProtocol: { credential: {} } }));
  expect(() => httpResource('POST', URL_, { n: 1e300 * 1e300 })).toThrow();
});
