/**
 * The HTTP guard reads the address the router uses: the request's own URL,
 * with a host that is a plain host and port and agrees with the Host header.
 * Mirrors tests/test_guard_http_host.py.
 */

import { Agent, Guard, MemoryReplayStore, checkRequest, policyFromObject, statusFor } from '../src';

const TARGET = 'api';
const INVALID = 'invalid resource';
const NOT_PLAIN = "the request's Host header is not a plain host and port";
const DISAGREES = "the request's URL names another host than its Host header";
const URL_NOT_PLAIN = "the request's URL does not name a plain host and port";

let agent: Agent;

beforeAll(async () => {
  agent = await Agent.create(undefined, { persist: false });
});

function guard(resource = '**'): Guard {
  const policy = policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { issuers: [agent.did] },
      checks: { revocation: false },
      rules: [{ did: agent.did, allow: [{ action: '*', resource }] }],
    },
    { env: {} },
  );
  return new Guard(policy, { replayStore: new MemoryReplayStore() });
}

async function credential(resource: string): Promise<string> {
  return JSON.stringify(await agent.sign({ action: 'call', target: TARGET, resource }));
}

/** A Request as glue code for Express or node:http builds it: the URL from the Host header and the request target. */
function fromHostHeader(host: string, target: string, signedFor: string): Promise<Request> {
  return credential(signedFor).then(
    (cred) => new Request(`http://${host}${target}`, { headers: { host, 'Vouch-Credential': cred } }),
  );
}

async function check(g: Guard, request: Request) {
  return checkRequest(g, request, { action: 'call' });
}

describe('a Host header cannot change the path the rules see', () => {
  test('the path cannot move into the query', async () => {
    const g = guard('GET http://testserver/public/**');
    const honest = await fromHostHeader('testserver', '/admin/delete', 'GET http://testserver/admin/delete');
    expect((await check(g, honest)).reason).toBe('resource outside scope');
    // The router reads /admin/delete; the URL built from this Host header reads /public/x.
    const request = await fromHostHeader('testserver/public/x?', '/admin/delete', 'GET http://testserver/public/x?/admin/delete');
    expect(new URL(request.url).pathname).toBe('/public/x');
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, NOT_PLAIN, 403]);
  });

  test('the path cannot move into a fragment', async () => {
    const g = guard('GET http://testserver/public/x');
    const request = await fromHostHeader('testserver/public/x#', '/admin/delete', 'GET http://testserver/public/x');
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail]).toEqual([false, INVALID, NOT_PLAIN]);
  });

  test('the whole path cannot be dropped', async () => {
    const g = guard('GET http://testserver/**');
    const request = await fromHostHeader('testserver#', '/admin/delete', 'GET http://testserver/');
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail]).toEqual([false, INVALID, NOT_PLAIN]);
  });
});

const BAD_HOSTS = [
  'testserver/public/x?',
  'testserver/public/x#',
  'testserver/admin',
  'testserver?x',
  'testserver#',
  'user@testserver',
  'testserver@evil.example',
  'test\\server',
  'test server',
  'test%2eserver',
  'test%server',
  'testserver:abc',
  'testserver:80x',
  'testserver:',
  'testserver:99999',
  'testserver:+80',
  '',
  '[::1',
  '::1',
  '[fe80::1%25eth0]',
  '[::1]x',
  '[not-ipv6]',
  'a..b',
  '.testserver',
  'testserver, evil.example',
  'testserver;evil.example',
  'caf\u00e9.example',
];

describe('a Host header that is more than a host and a port', () => {
  test.each(BAD_HOSTS)('%j is refused before the credential is read', async (host) => {
    const g = guard();
    const cred = await credential('GET http://testserver/admin/delete');
    const request = new Request('http://testserver/admin/delete', { headers: { host, 'Vouch-Credential': cred } });
    expect(request.headers.get('host')).toBe(host);
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, NOT_PLAIN, 403]);
  });
});

describe('the URL and the Host header must name one host', () => {
  test.each([
    // An absolute-form target (GET http://other.example/... with Host: testserver): the URL comes from the target.
    ['http://other.example/admin/delete', 'testserver'],
    ['http://testserver/admin/delete', 'other.example'],
    ['http://testserver:8080/admin/delete', 'testserver'],
    ['http://testserver/admin/delete', 'testserver:8080'],
    ['https://testserver/admin/delete', 'testserver:80'],
    ['http://[::1]:8080/admin/delete', '[::2]:8080'],
    ['http://127.0.0.1/admin/delete', '127.0.0.2'],
  ])('%s with Host %s is refused', async (url, host) => {
    const g = guard();
    const cred = await credential(`GET ${new URL(url).href}`);
    const decision = await check(g, new Request(url, { headers: { host, 'Vouch-Credential': cred } }));
    expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, DISAGREES, 403]);
  });

  test('a resource function, which may read the URL, is held to the same', async () => {
    const g = guard('app/**');
    const cred = await credential('app/public/x');
    const request = new Request('http://testserver/public/x?/admin/delete', {
      headers: { host: 'other.example', 'Vouch-Credential': cred },
    });
    const decision = await checkRequest(g, request, {
      action: 'call',
      resource: (r) => `app${new URL(r.url).pathname}`,
    });
    expect([decision.allowed, decision.reason, decision.detail]).toEqual([false, INVALID, DISAGREES]);
  });

  test('a resource template does not read the URL, so only the Host header is checked', async () => {
    const g = guard('reports/**');
    // A framework that writes its own name into the URL, whatever the Host header says.
    const send = async (host: string) => {
      const cred = await credential('reports/q3');
      const request = new Request('http://localhost:3000/reports/q3', { headers: { host, 'Vouch-Credential': cred } });
      return checkRequest(g, request, { action: 'call', resource: 'reports/{name}', params: { name: 'q3' } });
    };
    expect((await send('api.example.com')).allowed).toBe(true);
    const bad = await send('api.example.com/x?');
    expect([bad.allowed, bad.reason, bad.detail]).toEqual([false, INVALID, NOT_PLAIN]);
  });

  test('a URL whose own host is not a plain host is refused', async () => {
    const g = guard();
    const url = 'http://evil.example;.testserver/admin/delete';
    const cred = await credential(`GET ${url}`);
    const decision = await check(g, new Request(url, { headers: { 'Vouch-Credential': cred } }));
    expect([decision.allowed, decision.reason, decision.detail]).toEqual([false, INVALID, URL_NOT_PLAIN]);
  });
});

describe('ordinary requests still pass', () => {
  test.each([
    ['http://testserver/items?page=2', 'testserver'],
    ['http://testserver:8000/items?page=2', 'testserver:8000'],
    ['http://testserver/items?page=2', 'testserver:80'],
    ['https://api.example.com/items?page=2', 'api.example.com:443'],
    ['http://testserver/items?page=2', 'TestServer'],
    ['http://api.example.com./items?page=2', 'api.example.com.'],
    ['http://my_service:8080/items?page=2', 'my_service:8080'],
    ['http://127.0.0.1:8080/items?page=2', '127.0.0.1:8080'],
    ['http://[::1]:8080/items?page=2', '[::1]:8080'],
    ['http://[::1]/items?page=2', '[0:0:0:0:0:0:0:1]'],
    ['https://[2001:db8::1]/items?page=2', '[2001:db8::1]:443'],
    ['http://testserver:65535/items?page=2', 'testserver:65535'],
    ['http://testserver/items?page=2', null],
  ])('%s with Host %s', async (url, host) => {
    const g = guard();
    const cred = await credential(`GET ${url}`);
    const headers: Record<string, string> = { 'Vouch-Credential': cred };
    if (host !== null) headers.host = host;
    const decision = await check(g, new Request(url, { headers }));
    expect([decision.allowed, decision.reason]).toEqual([true, undefined]);
  });

  test('escaped marks in the path stay as the client sent them', async () => {
    const g = guard('GET http://testserver/files/**');
    for (const path of ['/files/what%3F', '/files/a%23b', '/files/100%25']) {
      const cred = await credential(`GET http://testserver${path}`);
      const decision = await check(g, new Request(`http://testserver${path}`, { headers: { host: 'testserver', 'Vouch-Credential': cred } }));
      expect([path, decision.allowed]).toEqual([path, true]);
    }
  });
});
