/**
 * The HTTP guard checks the address the router routes: the request's own URL,
 * with a host that is a plain host and port and agrees with the Host header,
 * and a path and query that every reader splits the same way. Mirrors
 * tests/test_guard_http_host.py.
 */

import { AgentIdentity, Guard, MemoryReplayStore, checkRequest, httpResource, policyFromObject, statusFor } from '../src';

const TARGET = 'api';
const INVALID = 'invalid resource';
const NOT_PLAIN = "the request's Host header is not a plain host and port";
const DISAGREES = "the request's URL names another host than its Host header";
const URL_NOT_PLAIN = "the request's URL does not name a plain host and port";
const NOT_PLAIN_TARGET = 'the request target is not a plain path and query';
const HOST_CASE = "the request's Host header must be in lower case";
const PORT_ZEROS = "the request's Host header must write its port without leading zeros";
const DEFAULT_PORT = "the request's Host header must leave out the default port, 80 for http and 443 for https";
const UNSIGNED_BODY = 'a request with this method must be sent without a body';
const BODY_MISSING = "the request's body did not reach the guard";

let agent: AgentIdentity;

beforeAll(async () => {
  agent = await AgentIdentity.create(undefined, { persist: false });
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
 * the URL parser reads differently, then build the URL from the Host header and the target the router read, and
 * pass the body's bytes (`req.body` under `express.raw()`). Undefined when the glue refuses.
 */
function nodeRequest(
  host: string,
  originalUrl: string,
  headers: Record<string, string> = {},
  method = 'GET',
  body?: Uint8Array,
): Request | undefined {
  const target = new URL(originalUrl, 'http://localhost');
  if (target.pathname + target.search !== originalUrl) return undefined;
  return new Request(`http://${host}${originalUrl}`, {
    method,
    headers: { ...headers, host },
    body: ['GET', 'HEAD'].includes(method) ? undefined : body,
  });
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
    const g = guard();
    const request = await signedNodeRequest('testserver/b/x?', '/a/x', 'GET http://testserver/a/x');
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, NOT_PLAIN, 403]);
  });

  test('a Host header with a path and a hash is refused', async () => {
    const g = guard();
    const request = await signedNodeRequest('testserver/b/x#', '/a/x', 'GET http://testserver/a/x');
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail]).toEqual([false, INVALID, NOT_PLAIN]);
  });

  test('a Host header that ends in a hash is refused', async () => {
    const g = guard();
    const request = await signedNodeRequest('testserver#', '/a/x', 'GET http://testserver/a/x');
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
  'testserver:0',
  'testserver:00',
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
    const g = guard();
    const request = new Request('http://testserver/a/x', {
      headers: { host: 'other.example', 'Vouch-Credential': await credential('app/a/x') },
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

/** Host headers that pass, on http. The guard signs each one as it was sent. tests/test_guard_http_host.py holds the same list. */
const HOST_FORMS = [
  'testserver',
  'testserver:8000',
  'testserver:443',
  'api.example.com:443',
  'api.example.com.',
  'my_service:8080',
  '1.example',
  'example.com1',
  '127.0.0.1',
  '127.0.0.1:8080',
  '0.0.0.0',
  '255.255.255.255:8080',
  '[::1]',
  '[::1]:8080',
  '[::1]:443',
  '[::]',
  '[2001:db8::1]:443',
  '[::ffff:7f00:1]',
  '[1:0:0:1::1]',
  '[1::2:0:0:3:4]',
  '[1:2:3:4:5:6:7:0]',
  '[0:0:1::]',
  'xn--caf-dma.example',
  'api.xn--mnchen-3ya.example',
  'xn--80ak6aa92e.example',
  'xn--fiq228c.example',
  'xn--zca.example',
  'xn--ls8h.example',
  'testserver:65535',
];

/**
 * A scheme, a Host header whose port is written in another way than the URL parser writes it, and the refusal's
 * detail. tests/test_guard_http_host.py holds the same table.
 */
const PORT_FORMS: Array<[string, string, string]> = [
  ['http', 'testserver:80', DEFAULT_PORT],
  ['http', '[::1]:80', DEFAULT_PORT],
  ['https', 'api.example.com:443', DEFAULT_PORT],
  ['https', '[2001:db8::1]:443', DEFAULT_PORT],
  ['http', 'testserver:0080', PORT_ZEROS],
  ['http', 'testserver:08000', PORT_ZEROS],
  ['http', 'testserver:01', PORT_ZEROS],
  ['http', '[::1]:080', PORT_ZEROS],
  ['https', 'api.example.com:0443', PORT_ZEROS],
  ['https', 'api.example.com:080', PORT_ZEROS],
];

/** Host headers with an upper-case letter. Both guards refuse them, with a detail that says to send it in lower case. */
const UPPER_CASE_HOSTS = ['TestServer', 'API.example.com', 'Api.Example.Com:80', 'XN--CAF-DMA.example', '[2001:DB8::1]', '[::FFFF:7f00:1]'];

/**
 * Host headers that name a host in another form than the one a URL parser writes: a long IPv6 form, or an `xn--`
 * label that is not the encoded form of an international name. Both guards refuse them.
 * tests/test_guard_http_host.py holds the same list.
 */
const NOT_ONE_FORM = [
  '[0:0::1]:8080',
  '[0:0:0:0:0:0:0:1]',
  '[2001:db8:0:0:0:0:0:1]',
  '[::ffff:127.0.0.1]',
  '[1:0:0:1:0:0:0:1]',
  '[1:0:0:2:0:0:3:4]',
  '[0:0:1:0:0:0:0:0]',
  '[::0]',
  '[0::]',
  'xn--a',
  'xn--',
  'xn--abc',
  'xn--abc-',
  'a.xn--a',
  'xn---abc',
  'xn--dca',
  'xn--e-xbb',
  'xn--ab-m1t',
  'xn--a-95a',
  'xn--jm6c',
];

describe('one form for each host', () => {
  test.each(NOT_ONE_FORM)('Host %s is refused', async (host) => {
    const g = guard();
    const request = await signedFor('http://testserver/a/x', 'GET http://testserver/a/x', { host });
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, NOT_PLAIN, 403]);
  });

  test.each([...NOT_ONE_FORM, ...UPPER_CASE_HOSTS].filter((host) => parses(`http://${host}/`)))(
    'Host %s is refused where a framework builds the URL from it',
    async (host) => {
      const g = guard();
      const url = `http://${host}/a/x`;
      const request = new Request(url, { headers: { host, 'Vouch-Credential': await credential(`GET ${new URL(url).href}`) } });
      const decision = await check(g, request);
      expect([decision.allowed, decision.detail]).toEqual([false, UPPER_CASE_HOSTS.includes(host) ? HOST_CASE : NOT_PLAIN]);
    },
  );

  test('a URL that cannot be read is refused, not thrown', async () => {
    const g = guard();
    for (const resource of [undefined, 'reports/{name}']) {
      const request = await signedFor('http://testserver/reports/q3');
      // A server may hand over a URL string it never parsed, such as one built from Host: xn--a.
      Object.defineProperty(request, 'url', { value: 'http://xn--a/reports/q3' });
      const decision = await checkRequest(g, request, { action: 'call', resource, params: { name: 'q3' } });
      expect([decision.allowed, decision.reason, decision.detail]).toEqual([false, INVALID, URL_NOT_PLAIN]);
    }
  });

  test('a URL that cannot be read is refused with the answer 403', async () => {
    const g = guard();
    const request = await signedFor('http://testserver/reports/q3');
    Object.defineProperty(request, 'url', { value: 'http://xn--a/reports/q3' });
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, statusFor(decision)]).toEqual([false, INVALID, 403]);
  });

  // The Python guard accepts these two: right-to-left text that breaks the URL parser's full rules for
  // international names (the label `אa` and the label `اa`).
  test.each(['xn--a-zhc', 'xn--a-ymc'])('Host %s, a rare international name the full rules refuse, is refused', async (host) => {
    expect(parses(`http://${host}/`)).toBe(false);
    const g = guard();
    const request = await signedFor('http://testserver/a/x', 'GET http://testserver/a/x', { host });
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, NOT_PLAIN, 403]);
  });

  test.each(HOST_FORMS)('Host %s is signed as sent', async (host) => {
    const g = guard();
    // As Hono's node server does: the URL is built from the Host header.
    const request = new Request(`http://${host}/items?page=2`, {
      headers: { host, 'Vouch-Credential': await credential(`GET http://${host}/items?page=2`) },
    });
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason]).toEqual([true, undefined]);
  });

  test.each(UPPER_CASE_HOSTS)('Host %s is refused with its own detail', async (host) => {
    const g = guard();
    for (const options of [{}, { resource: 'reports/{name}', params: { name: 'q3' } }, { resource: () => 'app/a' }]) {
      const request = await signedFor('http://testserver/reports/q3', 'GET http://testserver/reports/q3', { host });
      const decision = await checkRequest(g, request, { action: 'call', ...options });
      expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, HOST_CASE, 403]);
    }
  });

  test.each(PORT_FORMS)('on %s, Host %s is refused', async (scheme, host, detail) => {
    const g = guard();
    const name = host.slice(0, host.lastIndexOf(':'));
    // A framework that builds the URL from the Host header, one that keeps its own URL, and a template route.
    for (const url of [`${scheme}://${host}/reports/q3`, `${scheme}://${name}/reports/q3`]) {
      for (const options of [{}, { resource: 'reports/{name}', params: { name: 'q3' } }]) {
        const request = await signedFor(url, `GET ${new URL(url).href}`, { host });
        const decision = await checkRequest(g, request, { action: 'call', ...options });
        expect([url, decision.allowed, decision.reason, decision.detail]).toEqual([url, false, INVALID, detail]);
      }
    }
  });

  test('each scheme keeps the other scheme\'s default port', async () => {
    const g = guard();
    for (const [url, host] of [
      ['https://api.example.com:80/items', 'api.example.com:80'],
      ['http://api.example.com:443/items', 'api.example.com:443'],
    ]) {
      const decision = await check(g, await signedFor(url, undefined, { host }));
      expect([url, decision.allowed, decision.reason]).toEqual([url, true, undefined]);
    }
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

  test.each(['http://testserver/a#/b', 'http://testserver/a#', 'http://testserver/a?x=1#y', 'http://testserver/#'])(
    'the URL %s, which holds a #, is refused on every route',
    async (url) => {
      const g = guard();
      const request = await signedFor(url, `GET ${url.split('#')[0]}`);
      expect(request.url).toContain('#');
      for (const options of [{}, { resource: 'reports/{name}', params: { name: 'q3' } }, { resource: () => 'app/a' }]) {
        const decision = await checkRequest(g, request, { action: 'call', ...options });
        expect([decision.allowed, decision.reason, decision.detail]).toEqual([false, INVALID, NOT_PLAIN_TARGET]);
      }
    },
  );

  test.each(['http://testserver/a/x%23y', 'http://testserver/a/what%3F', 'http://testserver/a/x%3fy'])(
    'an escaped ? or # in the path, as in %s, is refused',
    async (url) => {
      const g = guard();
      const decision = await check(g, await signedFor(url, httpResource('GET', url)));
      expect([decision.allowed, decision.reason]).toEqual([false, INVALID]);
    },
  );

  test.each([
    'x=/../b',
    'x=/./a',
    'x=..&y=/..',
    'a=..\\..\\b',
    'a=x%2f..%2fb',
    'a=x%2F..%2Fb',
    'a=x%5c..%5Cb',
    '%2e%2e/b',
    'a=/%2E%2e/b',
    'a=/.%2e/b',
    'a=/%2e/b',
    'file=..%2Fsecret',
    'file=../secret',
    'file=%2e%2e%2Fsecret',
    'path=..%2Fsecret',
    'next=..%2F..&a=1',
    'next=/..&a=1',
    'next=/..%23x',
    'next=%EF%BC%8E%EF%BC%8E%EF%BC%8Fx',
    'next=%252e%252e%252fx',
    'q=%C3%28',
    'q=%FF',
    'x=..&y=.',
    '..',
    'dir=..',
    'dir=%2e%2e',
    'dir=..%0d%0a/etc',
    'dir=%20..',
    'f=..;x',
    '..=x',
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
    'http://testserver/files/%EF%BC%8E%EF%BC%8E',
    'http://testserver/files/a%EF%BC%8F..%EF%BC%8Fetc',
    'http://testserver/files/%E2%80%A5/x',
    'http://testserver/files/%252e%252e',
    'http://testserver/files/%252E%252E/x',
    'http://testserver/files/%FF',
    'http://testserver/files/%C3x',
    'http://testserver/files/..%3Fx',
    'http://testserver/files/..%0a/secret',
    'http://testserver/files/..%0d%0a/secret',
    'http://testserver/files/..%00/secret',
    'http://testserver/files/..%7f/secret',
    'http://testserver/files/..%c2%85/secret',
    'http://testserver/files/%20../secret',
    'http://testserver/files/..%EF%BC%9B/secret',
    'http://testserver/files/..%2500/secret',
  ])('the path of %s is refused', async (url) => {
    const g = guard();
    const decision = await check(g, await signedFor(url));
    expect([decision.allowed, decision.detail]).toEqual([false, NOT_PLAIN_TARGET]);
  });

  test.each([
    ['http://testserver/%61/x', 'http://testserver/a/x'],
    ['http://testserver/a/%41', 'http://testserver/a/A'],
    ['http://testserver/a/%5A', 'http://testserver/a/Z'],
    ['http://testserver/a/%7a', 'http://testserver/a/z'],
    ['http://testserver/a/%30', 'http://testserver/a/0'],
    ['http://testserver/a/%39', 'http://testserver/a/9'],
    ['http://testserver/a/b%2Dc', 'http://testserver/a/b-c'],
    ['http://testserver/a/b%2ec', 'http://testserver/a/b.c'],
    ['http://testserver/a/b%5Fc', 'http://testserver/a/b_c'],
    ['http://testserver/a/b%7ec', 'http://testserver/a/b~c'],
    ['http://testserver/a/my%20report', 'http://testserver/a/my%20report'],
    ['http://testserver/a/caf%c3%a9', 'http://testserver/a/caf%C3%A9'],
    ['http://testserver/a/caf\u00e9', 'http://testserver/a/caf%C3%A9'],
    ["http://testserver/a/it's", 'http://testserver/a/it%27s'],
    ['http://testserver/a%3Bb', 'http://testserver/a%3Bb'],
    ["http://testserver/items?q='x y'&r=%c3%a9&s=%61", 'http://testserver/items?q=%27x%20y%27&r=%C3%A9&s=a'],
  ])('the path and query of %s are signed in one form, as %s', async (url, signed) => {
    const g = guard();
    const decision = await check(g, await signedFor(url, `GET ${signed}`));
    expect([decision.allowed, decision.reason]).toEqual([true, undefined]);
    expect(httpResource('GET', url)).toBe(`GET ${signed}`);
  });

  test('an escaped letter on a template route is read as the router reads it', async () => {
    const g = guard('reports/**');
    const request = await signedFor('http://testserver/%72eports/q3', 'reports/q3');
    const decision = await checkRequest(g, request, { action: 'call', resource: 'reports/{name}', params: { name: 'q3' } });
    expect([decision.allowed, decision.reason]).toEqual([true, undefined]);
  });

  test.each([
    'http://testserver/items?next=/home',
    'http://testserver/items?url=http://a.example/b//c',
    'http://testserver/items?v=1.2..3&w=...',
    'http://testserver/items?p=/a/.b/c',
    'http://testserver/items?path=a/b&redirect=/home',
    'http://testserver/items?v=1.2&range=1..5',
    'http://testserver/a/',
    'http://testserver/a/.well-known/x',
    'http://testserver/a/a..b',
    'http://testserver/a/report.v2..final.pdf',
    'http://testserver/a/my%20report',
    'http://testserver/a/caf%C3%A9',
    'http://testserver/a/%21%28x%29',
    'http://testserver/a/(x)!',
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

  test('an escaped letter passes the glue and the guard reads it as the router does', async () => {
    const g = guard();
    const request = await signedNodeRequest('testserver', '/%61/x', 'GET http://testserver/a/x');
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason]).toEqual([true, undefined]);
  });

  test('passes the body, so a route that signs the body works', async () => {
    const g = guard();
    const body = new TextEncoder().encode('{"total":5}');
    const signed = httpResource('POST', 'http://testserver/b/orders', body);
    const headers = { 'Vouch-Credential': await credential(signed), 'content-type': 'application/json' };
    const request = nodeRequest('testserver', '/b/orders', headers, 'POST', body);
    expect((await check(g, request as Request)).allowed).toBe(true);
    // A credential for an empty body does not cover this one.
    const emptySigned = httpResource('POST', 'http://testserver/b/orders', new Uint8Array());
    const other = nodeRequest('testserver', '/b/orders', { ...headers, 'Vouch-Credential': await credential(emptySigned) }, 'POST', body);
    expect((await check(g, other as Request)).reason).toBe('credential does not match request');
  });

  test('a body that another parser read first is refused, not signed as empty', async () => {
    const g = guard();
    // express.json() ran before the guard's raw parser: req.body is an object, so the glue passes no body, while
    // the request's headers still announce one.
    const emptySigned = httpResource('POST', 'http://testserver/b/orders', new Uint8Array());
    for (const announced of [{ 'content-length': '11' }, { 'transfer-encoding': 'chunked' }]) {
      const headers = { 'Vouch-Credential': await credential(emptySigned), 'content-type': 'application/json', ...announced };
      for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
        const request = nodeRequest('testserver', '/b/orders', headers, method, undefined) as Request;
        expect(request.body).toBeNull();
        const decision = await check(g, request);
        expect([method, decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([
          method,
          false,
          INVALID,
          BODY_MISSING,
          403,
        ]);
      }
    }
    // With no body announced, an empty body is signed as empty.
    const headers = { 'Vouch-Credential': await credential(emptySigned), 'content-length': '0' };
    expect((await check(g, nodeRequest('testserver', '/b/orders', headers, 'POST') as Request)).allowed).toBe(true);
  });

  test.each(['GET', 'HEAD', 'OPTIONS'])('a %s that carries a body is refused', async (method) => {
    const g = guard();
    const signed = `${method} http://testserver/b/y`;
    for (const announced of [{ 'content-length': '2' }, { 'transfer-encoding': 'chunked' }]) {
      const request = nodeRequest('testserver', '/b/y', { 'Vouch-Credential': await credential(signed), ...announced }, method);
      const decision = await check(g, request as Request);
      expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, UNSIGNED_BODY, 403]);
    }
    const plain = nodeRequest('testserver', '/b/y', { 'Vouch-Credential': await credential(signed), 'content-length': '0' }, method);
    expect((await check(g, plain as Request)).allowed).toBe(true);
    const bare = nodeRequest('testserver', '/b/y', { 'Vouch-Credential': await credential(signed) }, method);
    expect((await check(g, bare as Request)).allowed).toBe(true);
  });

  test('a GET or HEAD cannot carry a body, and an OPTIONS body with no length header is read and refused', async () => {
    // HTTP/2 and HTTP/3 servers may hand over a body with neither Content-Length nor Transfer-Encoding.
    expect(() => new Request('http://testserver/b/y', { method: 'GET', body: 'x' })).toThrow(TypeError);
    expect(() => new Request('http://testserver/b/y', { method: 'HEAD', body: 'x' })).toThrow(TypeError);
    const g = guard();
    const signed = 'OPTIONS http://testserver/b/y';
    const body = new TextEncoder().encode('{"note":"a body"}');
    const request = nodeRequest('testserver', '/b/y', { 'Vouch-Credential': await credential(signed) }, 'OPTIONS', body) as Request;
    expect([request.headers.has('content-length'), request.headers.has('transfer-encoding')]).toEqual([false, false]);
    const decision = await check(g, request);
    expect([decision.allowed, decision.reason, decision.detail, statusFor(decision)]).toEqual([false, INVALID, UNSIGNED_BODY, 403]);
    // An empty body still passes, and the route can read it.
    const empty = nodeRequest('testserver', '/b/y', { 'Vouch-Credential': await credential(signed) }, 'OPTIONS', new Uint8Array()) as Request;
    expect((await check(g, empty)).allowed).toBe(true);
    expect(await empty.text()).toBe('');
  });

  test('a route that names its own resource does not read the body', async () => {
    const g = guard();
    const request = nodeRequest('testserver', '/b/y', { 'Vouch-Credential': await credential('files/y'), 'content-length': '2' });
    const decision = await checkRequest(g, request as Request, { action: 'call', resource: 'files/{name}', params: { name: 'y' } });
    expect([decision.allowed, decision.reason]).toEqual([true, undefined]);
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
    ['https://api.example.com/items?page=2', 'api.example.com'],
    ['http://api.example.com./items?page=2', 'api.example.com.'],
    ['http://my_service:8080/items?page=2', 'my_service:8080'],
    ['http://127.0.0.1:8080/items?page=2', '127.0.0.1:8080'],
    ['http://[::1]:8080/items?page=2', '[::1]:8080'],
    ['https://[2001:db8::1]/items?page=2', '[2001:db8::1]'],
    ['http://testserver:65535/items?page=2', 'testserver:65535'],
    ['http://testserver/items?page=2', null],
  ])('%s with Host %s', async (url, host) => {
    const g = guard();
    const decision = await check(g, await signedFor(url, undefined, host === null ? {} : { host }));
    expect([decision.allowed, decision.reason]).toEqual([true, undefined]);
  });

  test('an escaped % in the path stays as the client sent it, and an escaped ? or # is refused', async () => {
    const g = guard('GET http://testserver/a/**');
    for (const [path, allowed] of [['/a/100%25', true], ['/a/what%3F', false], ['/a/a%23b', false]] as const) {
      const decision = await check(g, await signedFor(`http://testserver${path}`, undefined, { host: 'testserver' }));
      expect([path, decision.allowed]).toEqual([path, allowed]);
    }
  });
});

describe('an except holds whatever host the client names', () => {
  it.each(['api.example:8443', 'evil.example:8443', '10.0.0.5', 'testserver'])('Host %s', async (host) => {
    const policy = policyFromObject(
      {
        version: 1,
        target: TARGET,
        trust: { issuers: [agent.did] },
        checks: { revocation: false },
        rules: [
          {
            did: agent.did,
            allow: [{ action: '*', resource: '**', except: ['https://api.example:8443/a/private'] }],
          },
        ],
      },
      { env: {} },
    );
    const g = new Guard(policy, { replayStore: new MemoryReplayStore() });
    const ask = async (path: string): Promise<boolean> => {
      const request = new Request(`https://${host}${path}`, {
        headers: { host, 'Vouch-Credential': await credential(`GET https://${host}${path}`) },
      });
      const decision = await checkRequest(g, request, { action: 'call' });
      if (!decision.allowed) expect(decision.reason).toBe('resource outside scope');
      return decision.allowed;
    };
    expect(await ask('/a/private/x')).toBe(false);
    expect(await ask('/a/public/x')).toBe(true);
  });
});

describe('an except that names only a host refuses every request of its entry', () => {
  it.each(['169.254.169.254', 'admin.corp.example', 'https://admin.corp.example'])('except %s', async (fence) => {
    for (const [action, refused] of [
      ['*', true],
      ['fetch', false],
    ] as const) {
      const allow = [
        ...(action === 'fetch' ? [{ action: 'call', resource: '**' }] : []),
        { action, resource: '**', except: [fence] },
      ];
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
      const g = new Guard(policy, { replayStore: new MemoryReplayStore() });
      const host = 'api.example';
      const request = new Request(`https://${host}/a/public/x`, {
        headers: { host, 'Vouch-Credential': await credential(`GET https://${host}/a/public/x`) },
      });
      const decision = await checkRequest(g, request, { action: 'call' });
      expect([action, decision.allowed, decision.allowed ? '' : decision.reason]).toEqual(
        refused ? [action, false, 'resource outside scope'] : [action, true, ''],
      );
    }
  });
});
