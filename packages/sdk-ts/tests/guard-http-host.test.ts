/**
 * The HTTP guard checks the address the router routes: the request's own URL,
 * with a host that is a plain host and port and agrees with the Host header,
 * and a path and query that every reader splits the same way. Mirrors
 * tests/test_guard_http_host.py.
 */

import { Agent, Guard, MemoryReplayStore, checkRequest, policyFromObject, statusFor } from '../src';

const TARGET = 'api';
const INVALID = 'invalid resource';
const NOT_PLAIN = "the request's Host header is not a plain host and port";
const DISAGREES = "the request's URL names another host than its Host header";
const URL_NOT_PLAIN = "the request's URL does not name a plain host and port";
const NOT_PLAIN_TARGET = 'the request target is not a plain path and query';

let agent: Agent;

beforeAll(async () => {
  agent = await Agent.create(undefined, { persist: false });
});

function guard(...resources: string[]): Guard {
  const allow = (resources.length > 0 ? resources : ['**']).map((resource) => ({ action: '*', resource }));
  const policy = policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { issuers: [agent.did] },
      checks: { revocation: false },
      rules: [{ did: agent.did, allow }],
    },
    { env: {} },
  );
  return new Guard(policy, { replayStore: new MemoryReplayStore() });
}

async function credential(resource: string): Promise<string> {
  return JSON.stringify(await agent.sign({ action: 'call', target: TARGET, resource }));
}

/**
 * The glue that the module comment of src/guard/http.ts gives for Express and node:http: refuse a target that
 * the URL parser reads differently, then build the URL from the Host header and the target the router read.
 * Undefined when the glue refuses.
 */
function nodeRequest(host: string, originalUrl: string, headers: Record<string, string> = {}): Request | undefined {
  const target = new URL(originalUrl, 'http://localhost');
  if (target.pathname + target.search !== originalUrl) return undefined;
  return new Request(`http://${host}${originalUrl}`, { headers: { ...headers, host } });
}

async function signedNodeRequest(host: string, originalUrl: string, signedFor: string): Promise<Request> {
  const request = nodeRequest(host, originalUrl, { 'Vouch-Credential': await credential(signedFor) });
  if (request === undefined) throw new Error(`the glue refused ${originalUrl}`);
  return request;
}

async function check(g: Guard, request: Request) {
  return checkRequest(g, request, { action: 'call' });
}

async function signedFor(url: string, signed = `GET ${url}`, headers: Record<string, string> = {}): Promise<Request> {
  return new Request(url, { headers: { ...headers, 'Vouch-Credential': await credential(signed) } });
}

describe('a Host header that holds more than a host', () => {
  test('a route outside the rule is refused', async () => {
    const g = guard('GET http://testserver/public/**');
    const request = await signedNodeRequest('testserver', '/admin/delete', 'GET http://testserver/admin/delete');
    expect((await check(g, request)).reason).toBe('resource outside scope');
  });

  test('a Host header with a path and a question mark is refused', async () => {
    const g = guard('GET http://testserver/public/**');
    const request = await signedNodeRequest('testserver/public/x?', '/admin/delete', 'GET http://testserver/public/x?/admin/delete');
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, NOT_PLAIN, 403]);
  });

  test('a Host header with a path and a hash is refused', async () => {
    const g = guard('GET http://testserver/public/x');
    const request = await signedNodeRequest('testserver/public/x#', '/admin/delete', 'GET http://testserver/public/x');
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail]).toEqual([false, INVALID, NOT_PLAIN]);
  });

  test('a Host header that ends in a hash is refused', async () => {
    const g = guard('GET http://testserver/**');
    const request = await signedNodeRequest('testserver#', '/admin/delete', 'GET http://testserver/');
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
    const request = await signedFor('http://testserver/admin/delete', undefined, { host });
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
    const decision = await check(g, await signedFor(url, `GET ${new URL(url).href}`, { host }));
    expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, DISAGREES, 403]);
  });

  test('a resource function, which may read the URL, is held to the same', async () => {
    const g = guard('app/**');
    const request = new Request('http://testserver/public/x?/admin/delete', {
      headers: { host: 'other.example', 'Vouch-Credential': await credential('app/public/x') },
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
    const decision = await check(g, await signedFor('http://evil.example;.testserver/admin/delete'));
    expect([decision.allowed, decision.reason, decision.detail]).toEqual([false, INVALID, URL_NOT_PLAIN]);
  });
});

describe('the checked path and query are the ones the router reads', () => {
  test('a query with dot pieces is refused', async () => {
    const g = guard('GET http://testserver/public/**');
    const decision = await check(g, await signedFor('http://testserver/admin/delete?x=/../../public/y'));
    expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, NOT_PLAIN_TARGET, 403]);
  });

  test('a query with dot pieces is refused on a template route too', async () => {
    const g = guard('reports/**');
    const request = await signedFor('http://testserver/reports/q3?x=/../../a', 'reports/q3');
    const decision = await checkRequest(g, request, { action: 'call', resource: 'reports/{name}', params: { name: 'q3' } });
    expect([decision.allowed, decision.detail]).toEqual([false, NOT_PLAIN_TARGET]);
  });

  test.each([
    'x=/../../public/y',
    'x=/./a',
    '..',
    'x=..&y=/..',
    'a=..\\..\\b',
    'a=x%2f..%2fb',
    'a=x%2F..%2Fb',
    'a=x%5c..%5Cb',
    '%2e%2e/b',
    'a=/%2E%2e/b',
    'a=/.%2e/b',
    'a=/%2e/b',
  ])('the query %j is refused', async (query) => {
    const g = guard();
    const decision = await check(g, await signedFor(`http://testserver/items?${query}`));
    expect([decision.allowed, decision.detail]).toEqual([false, NOT_PLAIN_TARGET]);
  });

  test.each([
    'http://testserver/orgs/mine/files//etc/passwd',
    'http://testserver//etc/passwd',
    'http://testserver/a//',
    'http://testserver/a%2F..%2Fb',
    'http://testserver/a%2f.%2fb',
    'http://testserver/a%5c..%5cb',
    'http://testserver/a/%2e%2e%2fb',
  ])('the path of %s is refused', async (url) => {
    const g = guard();
    const decision = await check(g, await signedFor(url));
    expect([decision.allowed, decision.detail]).toEqual([false, NOT_PLAIN_TARGET]);
  });

  test.each([
    'http://testserver/items?next=/home',
    'http://testserver/items?url=http://a.example/b//c',
    'http://testserver/items?v=1.2..3&w=...',
    'http://testserver/items?p=/a/.b/c',
    'http://testserver/files/public/',
    'http://testserver/files/.well-known/x',
    'http://testserver/files/a..b',
    'http://testserver/files/my%20report',
    'http://testserver/files/what%3F',
    'http://testserver/',
  ])('%s still passes', async (url) => {
    const g = guard();
    const decision = await check(g, await signedFor(url));
    expect([decision.allowed, decision.reason]).toEqual([true, undefined]);
  });
});

describe('the glue for Express and node:http', () => {
  test.each([
    '/admin/x/../../public/y',
    '/admin/x/./y',
    '/admin/x/%2e%2e/%2e%2e/public/y',
    '/admin/x/.%2E/public/y',
    '/admin/x\\..\\..\\public/y',
    '//evil.example/x',
    'http://other.example/x',
    '/admin/x?q=/../../public/y#frag',
  ])('refuses the target %j, which the URL parser reads differently', (target) => {
    expect(nodeRequest('testserver', target)).toBeUndefined();
  });

  test('a query with dot pieces passes the glue and the guard refuses it', async () => {
    const g = guard('GET http://testserver/public/**');
    const request = await signedNodeRequest('testserver', '/admin/x?q=/../../public/y', 'GET http://testserver/admin/x?q=/../../public/y');
    const decision = await check(g, request);
    expect([decision.allowed, decision.detail]).toEqual([false, NOT_PLAIN_TARGET]);
  });

  test.each(['/public/y', '/public/y?next=/home', '/public/my%20report', '/public/'])('passes the target %j', async (target) => {
    const g = guard();
    const request = await signedNodeRequest('testserver', target, `GET http://testserver${target}`);
    expect((await check(g, request)).allowed).toBe(true);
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
    const decision = await check(g, await signedFor(url, undefined, host === null ? {} : { host }));
    expect([decision.allowed, decision.reason]).toEqual([true, undefined]);
  });

  test('escaped marks in the path stay as the client sent them', async () => {
    const g = guard('GET http://testserver/files/**');
    for (const path of ['/files/what%3F', '/files/a%23b', '/files/100%25']) {
      const decision = await check(g, await signedFor(`http://testserver${path}`, undefined, { host: 'testserver' }));
      expect([path, decision.allowed]).toEqual([path, true]);
    }
  });
});
