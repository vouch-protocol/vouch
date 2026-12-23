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

function parses(url: string): boolean {
  try {
    new URL(url);
    return true;
  } catch {
    return false;
  }
}

async function check(g: Guard, request: Request) {
  return checkRequest(g, request, { action: 'call' });
}

async function signedFor(url: string, signed = `GET ${url}`, headers: Record<string, string> = {}): Promise<Request> {
  return new Request(url, { headers: { ...headers, 'Vouch-Credential': await credential(signed) } });
}

describe('a Host header that holds more than a host', () => {
  test('a route outside the rule is refused', async () => {
    const g = guard('GET http://testserver/b/**');
    const request = await signedNodeRequest('testserver', '/a/x', 'GET http://testserver/a/x');
    expect((await check(g, request)).reason).toBe('resource outside scope');
  });

  test('a Host header with a path and a question mark is refused', async () => {
    const g = guard('GET http://testserver/b/**');
    const request = await signedNodeRequest('testserver/b/x?', '/a/x', 'GET http://testserver/b/x?/a/x');
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, NOT_PLAIN, 403]);
  });

  test('a Host header with a path and a hash is refused', async () => {
    const g = guard('GET http://testserver/b/x');
    const request = await signedNodeRequest('testserver/b/x#', '/a/x', 'GET http://testserver/b/x');
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail]).toEqual([false, INVALID, NOT_PLAIN]);
  });

  test('a Host header that ends in a hash is refused', async () => {
    const g = guard('GET http://testserver/**');
    const request = await signedNodeRequest('testserver#', '/a/x', 'GET http://testserver/');
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail]).toEqual([false, INVALID, NOT_PLAIN]);
  });
});

const BAD_HOSTS = [
  'testserver/b/x?',
  'testserver/b/x#',
  'testserver/a',
  'testserver?x',
  'testserver#',
  'user@testserver',
  'testserver@other.example',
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
  'testserver, other.example',
  'testserver;other.example',
  'caf\u00e9.example',
];

/** Numbers that a URL parser reads as an IPv4 address, written in some other way than four decimal numbers from 0 to 255, or not an address at all. */
const NOT_A_DOTTED_QUAD = [
  '127.1',
  '0x7f.1',
  '0x7f000001',
  '2130706433',
  '0177.0.0.1',
  '127.0.0.01',
  '09.1.1.1',
  '127.0.0.1.',
  '1.2.3.256',
  '1.2.3.4.5',
  '1.',
  'a.1',
  'a.0x',
  'a.0x1f',
];

describe('a Host header that is more than a host and a port', () => {
  test.each([...BAD_HOSTS, ...NOT_A_DOTTED_QUAD])('%j is refused before the credential is read', async (host) => {
    const g = guard();
    const request = await signedFor('http://testserver/a/x', undefined, { host });
    expect(request.headers.get('host')).toBe(host);
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, NOT_PLAIN, 403]);
  });

  test.each(NOT_A_DOTTED_QUAD.filter((host) => parses(`http://${host}/`)))(
    '%j is refused where a framework builds the URL from it',
    async (host) => {
      const g = guard();
      const request = new Request(`http://${host}/a/x`, {
        headers: { host, 'Vouch-Credential': await credential(`GET ${new URL(`http://${host}/a/x`).href}`) },
      });
      const decision = await check(g, request);
      expect([decision.allowed, decision.detail]).toEqual([false, NOT_PLAIN]);
    },
  );
});

describe('the URL and the Host header must name one host', () => {
  test.each([
    // An absolute-form target (GET http://other.example/... with Host: testserver): the URL comes from the target.
    ['http://other.example/a/x', 'testserver'],
    ['http://testserver/a/x', 'other.example'],
    ['http://testserver:8080/a/x', 'testserver'],
    ['http://testserver/a/x', 'testserver:8080'],
    ['https://testserver/a/x', 'testserver:80'],
    ['http://[::1]:8080/a/x', '[::2]:8080'],
    ['http://127.0.0.1/a/x', '127.0.0.2'],
  ])('%s with Host %s is refused', async (url, host) => {
    const g = guard();
    const decision = await check(g, await signedFor(url, `GET ${new URL(url).href}`, { host }));
    expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, DISAGREES, 403]);
  });

  test('a resource function, which may read the URL, is held to the same', async () => {
    const g = guard('app/**');
    const request = new Request('http://testserver/b/x?/a/x', {
      headers: { host: 'other.example', 'Vouch-Credential': await credential('app/b/x') },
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
    const numeric = await send('127.1');
    expect([numeric.allowed, numeric.detail]).toEqual([false, NOT_PLAIN]);
  });

  test('a URL whose own host is not a plain host is refused', async () => {
    const g = guard();
    const decision = await check(g, await signedFor('http://other.example;.testserver/a/x'));
    expect([decision.allowed, decision.reason, decision.detail]).toEqual([false, INVALID, URL_NOT_PLAIN]);
  });
});

/**
 * A Host header, and the host the guard signs for it on http. tests/test_guard_http_host.py holds the same table,
 * so both guards sign one host in one form.
 */
const HOST_FORMS: Array<[string, string]> = [
  ['testserver', 'testserver'],
  ['testserver:8000', 'testserver:8000'],
  ['testserver:80', 'testserver'],
  ['testserver:0080', 'testserver'],
  ['testserver:08000', 'testserver:8000'],
  ['TestServer', 'testserver'],
  ['API.Example.COM:443', 'api.example.com:443'],
  ['api.example.com.', 'api.example.com.'],
  ['my_service:8080', 'my_service:8080'],
  ['xn--caf-dma.example', 'xn--caf-dma.example'],
  ['1.example', '1.example'],
  ['example.com1', 'example.com1'],
  ['127.0.0.1', '127.0.0.1'],
  ['127.0.0.1:8080', '127.0.0.1:8080'],
  ['0.0.0.0', '0.0.0.0'],
  ['255.255.255.255:8080', '255.255.255.255:8080'],
  ['[::1]', '[::1]'],
  ['[::1]:8080', '[::1]:8080'],
  ['[::1]:80', '[::1]'],
  ['[0:0::1]:8080', '[::1]:8080'],
  ['[0:0:0:0:0:0:0:1]', '[::1]'],
  ['[2001:DB8::1]:443', '[2001:db8::1]:443'],
  ['[2001:db8:0:0:0:0:0:1]', '[2001:db8::1]'],
  ['[::ffff:127.0.0.1]', '[::ffff:7f00:1]'],
  ['[1:0:0:1:0:0:0:1]', '[1:0:0:1::1]'],
  ['[1:0:0:2:0:0:3:4]', '[1::2:0:0:3:4]'],
  ['[1:2:3:4:5:6:7:0]', '[1:2:3:4:5:6:7:0]'],
  ['[0:0:1:0:0:0:0:0]', '[0:0:1::]'],
  ['[0:0:0:0:0:0:0:0]', '[::]'],
  ['testserver:65535', 'testserver:65535'],
];

describe('one form for each host', () => {
  test.each(HOST_FORMS)('Host %s is signed as %s', async (host, named) => {
    const g = guard();
    // As Hono's node server does: the URL is built from the Host header.
    const request = new Request(`http://${host}/items?page=2`, {
      headers: { host, 'Vouch-Credential': await credential(`GET http://${named}/items?page=2`) },
    });
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason]).toEqual([true, undefined]);
  });
});

describe('the checked path and query are the ones the router reads', () => {
  test('a query with dot pieces is refused', async () => {
    const g = guard();
    const decision = await check(g, await signedFor('http://testserver/a?x=/../b'));
    expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, NOT_PLAIN_TARGET, 403]);
  });

  test('a query with dot pieces is refused on a template route too', async () => {
    const g = guard('reports/**');
    const request = await signedFor('http://testserver/reports/q3?x=/../b', 'reports/q3');
    const decision = await checkRequest(g, request, { action: 'call', resource: 'reports/{name}', params: { name: 'q3' } });
    expect([decision.allowed, decision.detail]).toEqual([false, NOT_PLAIN_TARGET]);
  });

  test.each([
    'x=/../b',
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
    'http://testserver/a//b',
    'http://testserver//a',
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
    'http://testserver/%61/x',
    'http://testserver/a/%41',
    'http://testserver/a/%5A',
    'http://testserver/a/%7a',
    'http://testserver/a/%30',
    'http://testserver/a/%39',
    'http://testserver/a/b%2Dc',
    'http://testserver/a/b%2ec',
    'http://testserver/a/b%5Fc',
    'http://testserver/a/b%7ec',
  ])('the path of %s, which escapes a letter, digit, "-", ".", "_" or "~", is refused', async (url) => {
    const g = guard();
    const decision = await check(g, await signedFor(url));
    expect([decision.allowed, decision.reason, decision.detail]).toEqual([false, INVALID, NOT_PLAIN_TARGET]);
  });

  test('an escaped letter is refused on a template route too', async () => {
    const g = guard('reports/**');
    const request = await signedFor('http://testserver/%72eports/q3', 'reports/q3');
    const decision = await checkRequest(g, request, { action: 'call', resource: 'reports/{name}', params: { name: 'q3' } });
    expect([decision.allowed, decision.detail]).toEqual([false, NOT_PLAIN_TARGET]);
  });

  test.each([
    'http://testserver/items?next=/home',
    'http://testserver/items?url=http://a.example/b//c',
    'http://testserver/items?v=1.2..3&w=...',
    'http://testserver/items?p=/a/.b/c',
    'http://testserver/items?path=a/b&redirect=/home',
    'http://testserver/items?q=%61',
    'http://testserver/a/',
    'http://testserver/a/.well-known/x',
    'http://testserver/a/a..b',
    'http://testserver/a/report.v2..final.pdf',
    'http://testserver/a/my%20report',
    'http://testserver/a/what%3F',
    'http://testserver/a/caf%C3%A9',
    'http://testserver/a/%21%28x%29',
    'http://testserver/',
  ])('%s still passes', async (url) => {
    const g = guard();
    const decision = await check(g, await signedFor(url));
    expect([decision.allowed, decision.reason]).toEqual([true, undefined]);
  });
});

describe('the glue for Express and node:http', () => {
  test.each([
    '/a/../b',
    '/a/./b',
    '/a/%2e%2e/b',
    '/a/.%2E/b',
    '/a\\..\\b',
    '//other.example/x',
    'http://other.example/x',
    '/a?x=/../b#frag',
  ])('refuses the target %j, which the URL parser reads differently', (target) => {
    expect(nodeRequest('testserver', target)).toBeUndefined();
  });

  test('a query with dot pieces passes the glue and the guard refuses it', async () => {
    const g = guard();
    const request = await signedNodeRequest('testserver', '/a?x=/../b', 'GET http://testserver/a?x=/../b');
    const decision = await check(g, request);
    expect([decision.allowed, decision.detail]).toEqual([false, NOT_PLAIN_TARGET]);
  });

  test('an escaped letter passes the glue and the guard refuses it', async () => {
    const g = guard();
    const request = await signedNodeRequest('testserver', '/%61/x', 'GET http://testserver/%61/x');
    const decision = await check(g, request);
    expect([decision.allowed, decision.detail]).toEqual([false, NOT_PLAIN_TARGET]);
  });

  test.each(['/b/y', '/b/y?next=/home', '/b/my%20report', '/b/'])('passes the target %j', async (target) => {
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
    const g = guard('GET http://testserver/a/**');
    for (const path of ['/a/what%3F', '/a/a%23b', '/a/100%25']) {
      const decision = await check(g, await signedFor(`http://testserver${path}`, undefined, { host: 'testserver' }));
      expect([path, decision.allowed]).toEqual([path, true]);
    }
  });
});
