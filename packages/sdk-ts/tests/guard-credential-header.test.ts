/**
 * A request carries one credential: one that sends two is refused as not
 * readable, as in Python (tests/test_strict_call_inputs.py). A `Request` gives
 * the lines of a header as one text, so that text is what the guard reads.
 */
import { createServer, request as httpRequest, type IncomingMessage } from 'node:http';
import type { AddressInfo } from 'node:net';

import { beforeEach, describe, expect, it, vi } from 'vitest';

import { Agent, Guard, MemoryReplayStore, checkRequest, policyFromObject, statusFor } from '../src/index';

const URL_ = 'https://api.example/items';

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
});

async function setup(credential: Record<string, unknown> = {}) {
  const agent = await Agent.create(undefined, { persist: false });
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
  const signed = async () => JSON.stringify(await agent.sign({ action: 'items', target: 'api', resource: `GET ${URL_}` }));
  return { guard, signed };
}

function asked(...values: string[]): Request {
  const headers = new Headers({ 'X-Other': 'a' });
  for (const value of values) headers.append('Vouch-Credential', value);
  return new Request(URL_, { headers });
}

describe('two Vouch-Credential headers', () => {
  it('are refused, whatever the second one holds', async () => {
    const { guard, signed } = await setup();
    const one = await signed();
    for (const values of [[one, await signed()], [one, one], [one, ''], ['', one], ['', ''], [one, 'x'], [one, '{}'], [one, 'null']]) {
      const decision = await checkRequest(guard, asked(...values), { action: 'items' });
      expect([decision.allowed, decision.reason, decision.detail], values.join('|').slice(-20)).toEqual([
        false,
        'credential not readable',
        'not valid JSON',
      ]);
      expect(statusFor(decision)).toBe(401);
    }
    // Sent once, the same credential is good, and none is no credential.
    expect((await checkRequest(guard, asked(one), { action: 'items' })).allowed).toBe(true);
    expect((await checkRequest(guard, asked(), { action: 'items' })).reason).toBe('no credential');
  });

  it('are read as the one text a Request makes of them', async () => {
    const { guard, signed } = await setup();
    // One credential cut at a comma between two of its values: joined, it reads as the credential that was signed.
    const text = await signed();
    const cut = text.indexOf(',"', text.indexOf('"type"'));
    const parts = asked(text.slice(0, cut), text.slice(cut + 1));
    expect(parts.headers.get('Vouch-Credential')).toBe(`${text.slice(0, cut)}, ${text.slice(cut + 1)}`);
    expect(JSON.parse(parts.headers.get('Vouch-Credential') ?? '')).toEqual(JSON.parse(text));
    expect((await checkRequest(guard, parts, { action: 'items' })).allowed).toBe(true);
    // Cut anywhere else, or with one credential more, the text is no credential.
    for (const values of [[text.slice(0, cut + 1), text.slice(cut + 1)], [text.slice(0, cut), text.slice(cut)], [text, text.slice(cut + 1)]]) {
      const decision = await checkRequest(guard, asked(...values), { action: 'items' });
      expect([decision.allowed, decision.reason]).toEqual([false, 'credential not readable']);
    }
  });

  it('over the size cap are too large', async () => {
    const { guard } = await setup({ maxBytes: 4096 });
    const decision = await checkRequest(guard, asked('x'.repeat(3000), 'x'.repeat(3000)), { action: 'items' });
    expect([statusFor(decision), decision.detail]).toEqual([413, 'credential too large']);
  });

  it('are refused as a Node.js server hands them over', async () => {
    const { guard, signed } = await setup();
    const answers: unknown[] = [];
    const server = createServer((req: IncomingMessage, res) => {
      const headers = new Headers();
      // The credential lines as Node.js hands them over. The Host line names this test
      // server, not URL_, so it stays out.
      for (let i = 0; i < req.rawHeaders.length; i += 2) {
        if (req.rawHeaders[i].toLowerCase() === 'vouch-credential') headers.append(req.rawHeaders[i], req.rawHeaders[i + 1]);
      }
      const joined = new Request(URL_, { headers: { 'Vouch-Credential': String(req.headers['vouch-credential']) } });
      void (async () => {
        for (const request of [joined, new Request(URL_, { headers })]) {
          const decision = await checkRequest(guard, request, { action: 'items' });
          answers.push(decision.allowed ? 'ran' : decision.reason);
        }
        res.end();
      })();
    });
    await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
    const send = (values: string[]) =>
      new Promise<void>((done, failed) => {
        const { port } = server.address() as AddressInfo;
        httpRequest({ port, host: '127.0.0.1', headers: { 'Vouch-Credential': values } }, (res) => {
          res.resume().on('end', done);
        })
          .on('error', failed)
          .end();
      });
    try {
      await send([await signed(), await signed()]);
      await send([await signed()]);
    } finally {
      server.close();
    }
    expect(answers).toEqual(['credential not readable', 'credential not readable', 'ran', 'credential already used']);
  });
});
