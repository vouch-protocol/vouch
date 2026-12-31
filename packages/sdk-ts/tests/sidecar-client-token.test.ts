/**
 * The sidecar client talks to the sidecar and to nobody else: no redirect, a
 * limit on the answer, and the token over plain http only to a nearby sidecar.
 * Every server here is local.
 */

import { execFile } from 'child_process';
import { EventEmitter } from 'events';
import * as fs from 'fs';
import * as http from 'http';
import { createRequire } from 'module';
import * as net from 'net';
import type { AddressInfo } from 'net';
import * as os from 'os';
import * as path from 'path';
import { Readable } from 'stream';

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { SidecarClient, SidecarError } from '../src';
import { MAX_ANSWER_BYTES } from '../src/vouch-client';

const TOKEN = 's3cret-token';
const INTENT = { action: 'read', target: 'reports', resource: 'reports/1' };
const NAMES = ['VOUCH_SIDECAR_TOKEN', 'VOUCH_SIDECAR_URL', 'HOME'];

interface Local {
  url: string;
  seen: { path: string; token: string | undefined; body: string }[];
}

const running: http.Server[] = [];
const kept: Record<string, string | undefined> = {};
const realFetch = globalThis.fetch;
// The modules the client loads, so a test can stand in for the network.
const builtin = createRequire(__filename);
const nodeHttp = builtin('http') as typeof http;
const nodeHttps = builtin('https') as typeof http;
const nodeDns = builtin('dns') as typeof import('dns');
const rawServers: net.Server[] = [];

/** A server that sends `data` as the whole answer, then hangs up. */
async function raw(data: string | Buffer): Promise<string> {
  const server = net.createServer((socket) => {
    socket.once('data', () => socket.end(data));
    socket.on('error', () => undefined);
  });
  rawServers.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

async function serve(answer?: (response: http.ServerResponse) => void): Promise<Local> {
  const seen: Local['seen'] = [];
  const server = http.createServer((request, response) => {
    let body = '';
    request.on('data', (piece) => (body += piece));
    request.on('end', () => {
      seen.push({ path: request.url ?? '', token: request.headers.authorization, body });
      if (answer) answer(response);
      else response.end('{"ready": true}');
    });
  });
  running.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, seen };
}

async function refusal(call: Promise<unknown>): Promise<SidecarError> {
  const error = await call.then(
    () => undefined,
    (e) => e,
  );
  expect(error).toBeInstanceOf(SidecarError);
  expect(String(error.message)).not.toContain(TOKEN);
  return error as SidecarError;
}

/**
 * A network that is never reached, for addresses on other machines. Node.js
 * requests (node:http and node:https) and fetch in a page both come to `mock`,
 * as `mock(href, options)`, and get the Response it gives.
 */
function noNetwork(status = 200, text = '{"ready": true}') {
  return standIn(vi.fn().mockImplementation(async () => new Response(text, { status })));
}

function standIn(mock: ReturnType<typeof vi.fn>) {
  globalThis.fetch = mock as unknown as typeof fetch;
  const request = (at: URL, options: http.RequestOptions) => {
    const sent = Object.assign(new EventEmitter(), {
      destroy: () => sent,
      end: (body?: string) => {
        Promise.resolve(mock(at.href, { ...options, body })).then(
          async (answer: Response) => {
            const response = Object.assign(Readable.from([Buffer.from(await answer.text())]), {
              statusCode: answer.status,
              statusMessage: answer.statusText || http.STATUS_CODES[answer.status],
            });
            sent.emit('response', response);
          },
          (error: Error) => sent.emit('error', error),
        );
        return sent;
      },
    });
    return sent;
  };
  vi.spyOn(nodeHttp, 'request').mockImplementation(request as never);
  vi.spyOn(nodeHttps, 'request').mockImplementation(request as never);
  return mock;
}

/** Run `call` as in a browser page: no Node.js, so the client uses fetch. */
async function inABrowser<T>(call: () => Promise<T>): Promise<T> {
  const node = Object.getOwnPropertyDescriptor(process.versions, 'node')!;
  Object.defineProperty(process.versions, 'node', { ...node, value: undefined });
  try {
    return await call();
  } finally {
    Object.defineProperty(process.versions, 'node', node);
  }
}

beforeEach(() => {
  for (const name of NAMES) kept[name] = process.env[name];
  delete process.env.VOUCH_SIDECAR_TOKEN;
  delete process.env.VOUCH_SIDECAR_URL;
  process.env.HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-client-'));
});

afterEach(async () => {
  globalThis.fetch = realFetch;
  vi.restoreAllMocks();
  fs.rmSync(process.env.HOME!, { recursive: true, force: true });
  for (const name of NAMES) {
    if (kept[name] === undefined) delete process.env[name];
    else process.env[name] = kept[name];
  }
  for (const server of running.splice(0)) {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
  for (const server of rawServers.splice(0)) await new Promise((resolve) => server.close(resolve));
});

describe('no proxy', () => {
  const DISPATCHER = Symbol.for('undici.globalDispatcher.1');

  it('a proxy set for fetch in the whole app gets nothing', async () => {
    // What setGlobalDispatcher(new ProxyAgent(...)) or NODE_USE_ENV_PROXY sets up.
    const proxied: unknown[] = [];
    const holder = globalThis as unknown as Record<symbol, unknown>;
    const kept = holder[DISPATCHER];
    holder[DISPATCHER] = {
      dispatch(options: unknown, handler: { onError?(error: Error): void }) {
        proxied.push(options);
        handler.onError?.(new Error('sent to the proxy'));
        return false;
      },
      close: async () => undefined,
      destroy: async () => undefined,
    };
    try {
      const sidecar = await serve();
      await new SidecarClient({ url: sidecar.url, token: TOKEN }).sign(INTENT);
      expect(sidecar.seen.map((one) => one.token)).toEqual([`Bearer ${TOKEN}`]);
      expect(proxied).toEqual([]);
    } finally {
      holder[DISPATCHER] = kept;
    }
  });

  it('every call has an agent of its own, never the global one', async () => {
    const plain = vi.spyOn(nodeHttp, 'request');
    const sidecar = await serve();
    await new SidecarClient({ url: sidecar.url, token: TOKEN }).health();
    await new SidecarClient({ url: sidecar.url, token: TOKEN }).health();
    const agents = plain.mock.calls.map((call) => (call[1] as http.RequestOptions).agent);
    expect(agents).toHaveLength(2);
    for (const agent of agents) {
      expect(agent).toBeInstanceOf(nodeHttp.Agent);
      expect(agent).not.toBe(nodeHttp.globalAgent);
    }
    expect(agents[0]).not.toBe(agents[1]);
    const secure = vi.spyOn(nodeHttps, 'request');
    await refusal(new SidecarClient({ url: sidecar.url.replace('http:', 'https:'), token: TOKEN }).health());
    const agent = (secure.mock.calls[0][1] as http.RequestOptions).agent;
    expect(agent).toBeInstanceOf(nodeHttps.Agent);
    expect(agent).not.toBe(nodeHttps.globalAgent);
  });
});

describe('a redirect', () => {
  it.each([300, 301, 302, 303, 304, 307, 308])('is not followed (%i)', async (status) => {
    const other = await serve();
    const sidecar = await serve((r) => r.writeHead(status, { Location: `${other.url}/sign` }).end());
    const client = new SidecarClient({ url: sidecar.url, token: TOKEN });
    expect((await refusal(client.sign(INTENT))).message).toMatch(/cannot reach the sidecar.*redirect/);
    // status 0, as in Python: a browser cannot see a redirect's status
    expect((await refusal(client.health())).status).toBe(0);
    expect(other.seen).toEqual([]);
    expect(sidecar.seen).toHaveLength(2);
  });

  it('to the same sidecar is not followed', async () => {
    const sidecar = await serve((r) => r.writeHead(307, { Location: '/other' }).end());
    await refusal(new SidecarClient({ url: sidecar.url, token: TOKEN }).sign(INTENT));
    expect(sidecar.seen.map((one) => one.path)).toEqual(['/sign']);
  });
});

describe('the size of the answer', () => {
  const endless = (r: http.ServerResponse, status = 200) => {
    r.writeHead(status);
    const piece = Buffer.alloc(65536, 'x');
    const more = () => {
      while (!r.destroyed) if (!r.write(piece)) return void r.once('drain', more);
    };
    more();
  };

  it.each([200, 500])('an answer without an end is refused (%i)', async (status) => {
    const sidecar = await serve((r) => endless(r, status));
    const error = await refusal(new SidecarClient({ url: sidecar.url, token: TOKEN }).sign(INTENT));
    expect(error.message).toMatch(/larger than/);
    expect(error.message.length).toBeLessThan(500);
  });

  it('is read up to the limit, and refused one byte over it', async () => {
    const text = (length: number) => `"${'x'.repeat(length - 2)}"`;
    const whole = await serve((r) => r.end(text(MAX_ANSWER_BYTES)));
    const answer = (await new SidecarClient({ url: whole.url }).health()) as unknown as string;
    expect(answer).toHaveLength(MAX_ANSWER_BYTES - 2);
    const over = await serve((r) => r.end(text(MAX_ANSWER_BYTES + 1)));
    expect((await refusal(new SidecarClient({ url: over.url }).health())).message).toMatch(/larger than/);
  });

  it('counts bytes, and joins a character cut between two pieces', async () => {
    const sidecar = await serve((r) => {
      const bytes = Buffer.from('{"name": "\u20ac\u{1f600}"}');
      r.write(bytes.subarray(0, 11));
      setTimeout(() => r.end(bytes.subarray(11)), 30);
    });
    expect(await new SidecarClient({ url: sidecar.url }).health()).toEqual({ name: '\u20ac\u{1f600}' });
  });

  it('a browser that gives no stream is held to the same limit', async () => {
    globalThis.fetch = (async () => ({
      ok: true,
      status: 200,
      statusText: 'OK',
      text: async () => `"${'x'.repeat(MAX_ANSWER_BYTES)}"`,
    })) as unknown as typeof fetch;
    const client = new SidecarClient({ url: 'http://127.0.0.1:8877' });
    const error = await refusal(inABrowser(() => client.health()));
    expect(error.message).toMatch(/larger than/);
  });

  it('a browser that does not answer in time is held to the timeout', async () => {
    globalThis.fetch = ((_: string, init: RequestInit) =>
      new Promise((_resolve, reject) =>
        init.signal!.addEventListener('abort', () => reject(new Error('aborted'))),
      )) as unknown as typeof fetch;
    const client = new SidecarClient({ url: 'http://127.0.0.1:8877', timeoutSeconds: 0.2 });
    const error = await refusal(inABrowser(() => client.health()));
    expect(error.message).toMatch(/cannot reach the sidecar.*within 0.2 seconds/);
  });

  it('an answer that stops halfway ends with the timeout', async () => {
    const sidecar = await serve((r) => void r.write('{"ready"'));
    const client = new SidecarClient({ url: sidecar.url, token: TOKEN, timeoutSeconds: 0.3 });
    const error = await refusal(client.health());
    expect([error.status, /within 0.3 seconds/.test(error.message)]).toEqual([0, true]);
  });

  it('an answer that comes bit by bit is held to the timeout', async () => {
    const sidecar = await serve((r) => {
      r.writeHead(200, { 'Content-Length': '100' });
      const tick = setInterval(() => (r.destroyed ? clearInterval(tick) : r.write('x')), 50);
    });
    const started = Date.now();
    const error = await refusal(new SidecarClient({ url: sidecar.url, timeoutSeconds: 0.4 }).health());
    expect(error.message).toMatch(/within 0.4 seconds/);
    expect(Date.now() - started).toBeLessThan(2000);
  });

  it('an answer cut off before its end cannot be used', async () => {
    const sidecar = await serve((r) => {
      r.writeHead(200, { 'Content-Length': '100' });
      r.write('{"ready"', () => r.destroy());
    });
    expect((await refusal(new SidecarClient({ url: sidecar.url }).health())).message).toMatch(/cannot reach the sidecar/);
  });

  it.each([200, 403])('a whole JSON object cut before its stated length is refused (%i)', async (status) => {
    const sidecar = await serve((r) => {
      r.writeHead(status, { 'Content-Length': '100' });
      r.write('{"did":"did:web:a.example","ok":true}', () => r.destroy());
    });
    const error = await refusal(new SidecarClient({ url: sidecar.url }).health());
    expect([error.status, error.message]).toEqual([
      0,
      `cannot reach the sidecar at ${sidecar.url}: the answer stopped before its end`,
    ]);
  });
});

describe('an answer cut short, or not JSON', () => {
  const chunked = (status: number, rest = '') =>
    `HTTP/1.1 ${status} OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\n{"ok":tru${rest}`;

  it.each([
    ['a chunk shorter than its size (200)', chunked(200)],
    ['a chunk shorter than its size (403)', chunked(403)],
    ['no last chunk', 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n{"ok":tru\r\n'],
  ])('a chunked answer cut short is refused: %s', async (_, data) => {
    const url = await raw(data);
    const error = await refusal(new SidecarClient({ url, token: TOKEN }).health());
    expect([error.status, error.message]).toEqual([0, `cannot reach the sidecar at ${url}: the answer stopped before its end`]);
  });

  it.each([
    ['ended by the hang-up', 'HTTP/1.0 200 OK\r\n\r\n{"ok": tr'],
    ['text', 'HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello'],
  ])('an answer that is not JSON is refused: %s', async (_, data) => {
    const url = await raw(data);
    const error = await refusal(new SidecarClient({ url, token: TOKEN }).health());
    expect([error.status, error.message]).toEqual([0, `cannot reach the sidecar at ${url}: the answer cannot be read as JSON`]);
  });

  it('a browser answer that is not JSON is refused the same way', async () => {
    globalThis.fetch = (async () => ({ ok: true, status: 200, statusText: 'OK', text: async () => '{"ok": tr' })) as unknown as typeof fetch;
    const client = new SidecarClient({ url: 'http://127.0.0.1:8877' });
    const error = await refusal(inABrowser(() => client.health()));
    expect(error.message).toBe('cannot reach the sidecar at http://127.0.0.1:8877: the answer cannot be read as JSON');
  });
});

describe('the time limit', () => {
  it('Infinity means no time limit', async () => {
    const sidecar = await serve((r) => void setTimeout(() => r.end('{"ready": true}'), 100));
    expect(await new SidecarClient({ url: sidecar.url, timeoutSeconds: Infinity }).health()).toEqual({ ready: true });
  });

  it.each([-1, -5, -Infinity, NaN, '5', '0.2', true, {}])('a timeoutSeconds of %s is refused when the client is made', (bad) => {
    expect(() => new SidecarClient({ url: 'http://127.0.0.1:8877', timeoutSeconds: bad as number })).toThrow(
      new RangeError(
        `timeoutSeconds is a number of seconds, or Infinity for no limit, not ${typeof bad === 'string' ? JSON.stringify(bad) : String(bad)}`
      )
    );
  });

  it.each([0, 1, 2.5, undefined, null])('a timeoutSeconds of %s is taken', (fine) => {
    expect(() => new SidecarClient({ timeoutSeconds: fine as number })).not.toThrow();
  });
});

describe('localhost', () => {
  it.each([true, false])(
    'is reached on this machine whatever a name server says (autoSelectFamily %s)',
    async (autoSelect) => {
      const sidecar = await serve();
      const port = new URL(sidecar.url).port;
      const asked: string[] = [];
      const real = nodeDns.lookup;
      vi.spyOn(nodeDns, 'lookup').mockImplementation(((host: string, ...rest: unknown[]) => {
        asked.push(host);
        // A name server that answers for localhost with another machine.
        return (real as (...a: unknown[]) => void)(host === 'localhost' ? '192.0.2.10' : host, ...rest);
      }) as never);
      const before = net.getDefaultAutoSelectFamily();
      net.setDefaultAutoSelectFamily(autoSelect);
      try {
        const client = new SidecarClient({ url: `http://localhost:${port}`, token: TOKEN, timeoutSeconds: 3 });
        expect(await client.health()).toEqual({ ready: true });
      } finally {
        net.setDefaultAutoSelectFamily(before);
      }
      expect(sidecar.seen.map((one) => one.token)).toEqual([`Bearer ${TOKEN}`]);
      expect(asked).not.toContain('localhost');
    }
  );
});

describe('a one-word name over plain http', () => {
  /** A name server that answers `answers` for vouch-sidecar, and the real lookup for every other host. */
  function resolve(answers: string[]): string[] {
    const asked: string[] = [];
    const real = nodeDns.lookup;
    vi.spyOn(nodeDns, 'lookup').mockImplementation(((host: string, options: unknown, done?: unknown) => {
      const callback = (typeof options === 'function' ? options : done) as (...a: unknown[]) => void;
      if (host !== 'vouch-sidecar') return (real as (...a: unknown[]) => void)(host, options, done);
      asked.push(host);
      const found = answers.map((address) => ({ address, family: address.includes(':') ? 6 : 4 }));
      const all = typeof options === 'object' && options !== null && (options as { all?: boolean }).all;
      if (all) callback(null, found);
      else callback(null, found[0].address, found[0].family);
    }) as never);
    return asked;
  }

  it.each([['8.8.8.8'], ['192.0.2.10'], ['2606:4700::1111'], ['::ffff:10.0.0.5'], ['100.64.0.1']])(
    'gets no token when the name stands for %s',
    async (answer) => {
      const asked = resolve([answer]);
      for (const autoSelect of [true, false]) {
        const before = net.getDefaultAutoSelectFamily();
        net.setDefaultAutoSelectFamily(autoSelect);
        try {
          const client = new SidecarClient({ url: 'http://vouch-sidecar:8877', token: TOKEN, timeoutSeconds: 2 });
          const error = await refusal(client.health());
          expect(error.message).toMatch(/vouch-sidecar.*private.*https/);
          expect(error.message).not.toContain(TOKEN);
        } finally {
          net.setDefaultAutoSelectFamily(before);
        }
      }
      expect(asked.length).toBeGreaterThan(0);
    }
  );

  it.each([true, false])('goes only to the private addresses the name stands for (autoSelectFamily %s)', async (autoSelect) => {
    const sidecar = await serve();
    const port = new URL(sidecar.url).port;
    resolve(['8.8.8.8', '127.0.0.1']);
    const before = net.getDefaultAutoSelectFamily();
    net.setDefaultAutoSelectFamily(autoSelect);
    try {
      const client = new SidecarClient({ url: `http://vouch-sidecar:${port}`, token: TOKEN, timeoutSeconds: 3 });
      expect(await client.health()).toEqual({ ready: true });
    } finally {
      net.setDefaultAutoSelectFamily(before);
    }
    expect(sidecar.seen.map((one) => one.token)).toEqual([`Bearer ${TOKEN}`]);
  });

  it.each(['http://[vouch-sidecar]:8877', 'http://xn--vouch-sidecar:8877', 'http://\u212aube:8877'])(
    'an odd spelling such as %s gets no token',
    async (url) => {
      const mock = noNetwork();
      const error = await refusal(new SidecarClient({ url, token: TOKEN }).health());
      expect(error.message).toMatch(/plain http|not the address of a sidecar/);
      expect(mock).not.toHaveBeenCalled();
    }
  );

  it('is not limited without a token', async () => {
    const sidecar = await serve();
    const port = new URL(sidecar.url).port;
    resolve(['127.0.0.1']);
    expect(await new SidecarClient({ url: `http://vouch-sidecar:${port}`, token: '' }).health()).toEqual({ ready: true });
    expect(sidecar.seen.map((one) => one.token)).toEqual([undefined]);
  });
});

describe('a Node.js without process.getBuiltinModule (18, and 20 before 20.16)', () => {
  const proc = process as unknown as { getBuiltinModule?: unknown };

  it('still sends with node:http, and never with fetch', async () => {
    const kept = Object.getOwnPropertyDescriptor(proc, 'getBuiltinModule');
    delete proc.getBuiltinModule;
    const fetched = vi.fn().mockRejectedValue(new Error('fetch was used'));
    globalThis.fetch = fetched as unknown as typeof fetch;
    try {
      const sidecar = await serve();
      expect(await new SidecarClient({ url: sidecar.url, token: TOKEN }).health()).toEqual({ ready: true });
      expect(sidecar.seen.map((one) => one.token)).toEqual([`Bearer ${TOKEN}`]);
      expect(fetched).not.toHaveBeenCalled();
    } finally {
      if (kept) Object.defineProperty(proc, 'getBuiltinModule', kept);
    }
  });

  it('refuses, and does not fall back to fetch, when node:http cannot be loaded', async () => {
    const kept = Object.getOwnPropertyDescriptor(proc, 'getBuiltinModule');
    proc.getBuiltinModule = () => undefined;
    const fetched = vi.fn().mockResolvedValue(new Response('{"ready": true}'));
    globalThis.fetch = fetched as unknown as typeof fetch;
    try {
      const error = await refusal(new SidecarClient({ url: 'http://127.0.0.1:8877', token: TOKEN }).health());
      expect(error.message).toMatch(/node:http cannot be loaded here, so nothing is sent/);
      expect(fetched).not.toHaveBeenCalled();
    } finally {
      if (kept) Object.defineProperty(proc, 'getBuiltinModule', kept);
      else delete proc.getBuiltinModule;
    }
  });

  it.each(['esm', 'cjs'] as const)('the %s bundle works there', async (format) => {
    const esbuild = await import('esbuild');
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-client-bundle-'));
    try {
      const bundle = path.join(dir, format === 'esm' ? 'client.mjs' : 'client.cjs');
      await esbuild.build({
        entryPoints: [path.join(__dirname, '..', 'src', 'vouch-client.ts')],
        outfile: bundle,
        bundle: true,
        format,
        platform: 'node',
        logLevel: 'silent',
      });
      const script = path.join(dir, 'run.mjs');
      fs.writeFileSync(
        script,
        [
          'delete process.getBuiltinModule;',
          "import http from 'node:http';",
          'const mod = await import(process.argv[2]);',
          'const { SidecarClient } = mod.SidecarClient ? mod : mod.default;',
          "const server = http.createServer((q, s) => s.end('{\"ok\":true}'));",
          "await new Promise((r) => server.listen(0, '127.0.0.1', r));",
          'try {',
          "  const client = new SidecarClient({ url: `http://127.0.0.1:${server.address().port}`, token: 't' });",
          '  console.log(JSON.stringify(await client.health()));',
          '} catch (e) { console.log(e.message); }',
          'server.close();',
        ].join('\n'),
      );
      const out = await new Promise<string>((resolve, reject) =>
        execFile(process.execPath, [script, bundle], { timeout: 20000 }, (error, stdout) =>
          error ? reject(error) : resolve(stdout.trim()),
        ),
      );
      expect(out).toBe('{"ok":true}');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 30000);
});

describe('the token over plain http', () => {
  const elsewhere = [
    'http://sidecar.example:8877',
    'HTTP://Sidecar.Example:8877',
    'http://8.8.8.8:8877',
    'http://134744072:8877', // 8.8.8.8 as one number
    'http://0x8080808:8877',
    'http://012.0.0.5:8877', // 10.0.0.5 in octal
    'http://167772165:8877', // 10.0.0.5 as one number
    'http://10.5:8877',
    'http://0.0.0.0:8877',
    'http://[::]:8877',
    'http://[2001:db8::1]:8877',
    'http://[::ffff:10.0.0.5]:8877',
    'http://127.0.0.1.example:8877',
    'http://localhost.example:8877',
    'http://vouch-sidecar.:8877',
    'http://vouch-sidecar.example:8877',
  ];

  it.each(elsewhere)('is not sent to %s', async (url) => {
    const mock = noNetwork();
    const given = new SidecarClient({ url, token: TOKEN });
    process.env.VOUCH_SIDECAR_TOKEN = TOKEN;
    const named = new SidecarClient({ url });
    for (const client of [given, named]) {
      for (const call of [client.sign(INTENT), client.health(), client.did(), client.publicKeys()]) {
        const error = await refusal(call);
        expect(error.status).toBe(0);
        expect(error.message).toMatch(/plain http.*https/);
      }
    }
    expect(mock).not.toHaveBeenCalled();
  });

  it.each([
    'http://vouch-sidecar:8877',
    'http://VOUCH-SIDECAR:8877',
    'http://10.0.0.5:8877',
    'http://172.18.0.2:8877',
    'http://192.168.1.20',
    'http://169.254.10.1',
    'http://[fd00::5]:8877',
    'http://[fe80::1]:8877',
  ])('goes over plain http to the nearby sidecar at %s', async (url) => {
    const mock = noNetwork();
    await new SidecarClient({ url, token: TOKEN }).health();
    process.env.VOUCH_SIDECAR_TOKEN = TOKEN;
    await new SidecarClient({ url }).health();
    expect(mock.mock.calls.map((call) => call[1].headers.Authorization)).toEqual([`Bearer ${TOKEN}`, `Bearer ${TOKEN}`]);
    expect(new URL(mock.mock.calls[0][0]).hostname).toBe(new URL(url).hostname);
  });

  it.each(['http://vouch-sidecar@8.8.8.8:8877', 'http://8.8.8.8@vouch-sidecar:8877', 'http://user:pass@10.0.0.5:8877'])(
    'a user name in %s never makes a host nearby',
    async (url) => {
      const mock = noNetwork();
      const error = await refusal(new SidecarClient({ url, token: TOKEN }).health());
      expect(error.message).toMatch(/user name or a password/);
      expect(error.message).not.toContain(TOKEN);
      expect(error.message).not.toContain(url);
      expect(mock).not.toHaveBeenCalled();
    },
  );

  it('a nearby sidecar gets no saved token', async () => {
    const folder = path.join(process.env.HOME!, '.vouch');
    fs.mkdirSync(folder, { mode: 0o700, recursive: true });
    fs.writeFileSync(path.join(folder, 'sidecar-token'), `${TOKEN}\n`, { mode: 0o600 });
    const mock = noNetwork();
    await new SidecarClient({ url: 'http://vouch-sidecar:8877' }).health();
    await new SidecarClient({ url: 'http://10.0.0.5:8877' }).health();
    expect(mock.mock.calls.map((call) => call[1].headers.Authorization)).toEqual([undefined, undefined]);
  });

  it('is not needed for an address on another host without one', async () => {
    const mock = noNetwork();
    expect(await new SidecarClient({ url: 'http://sidecar.example:8877' }).sign(INTENT)).toEqual({ ready: true });
    expect(mock.mock.calls[0][0]).toBe('http://sidecar.example:8877/sign');
    expect(mock.mock.calls[0][1].headers.Authorization).toBeUndefined();
  });

  it.each(['http://127.0.0.1:8877', 'http://localhost:8877', 'http://LOCALHOST', 'http://[::1]:8877/', ' http://127.0.0.1'])(
    'goes to this machine at %s',
    async (url) => {
      const mock = noNetwork();
      await new SidecarClient({ url, token: TOKEN }).health();
      expect(mock.mock.calls[0][1].headers.Authorization).toBe(`Bearer ${TOKEN}`);
      // A browser follows no redirect either.
      await inABrowser(() => new SidecarClient({ url, token: TOKEN }).health());
      expect(mock.mock.calls[1][1].headers.Authorization).toBe(`Bearer ${TOKEN}`);
      expect(mock.mock.calls[1][1].redirect).toBe('manual');
    },
  );

  it.each([
    ['http://127.1:8877', '127.1'],
    ['http://0x7f000001:8877', '0x7f000001'],
    ['http://127.0.0.1.:8877', '127.0.0.1.'],
    ['http://[::ffff:127.0.0.1]:8877', '[::ffff:127.0.0.1]'],
  ])('the refusal for %s names the address as written', async (url, written) => {
    noNetwork();
    const error = await refusal(new SidecarClient({ url, token: TOKEN }).health());
    expect(error.message.startsWith(`the token is not sent to ${written} over plain http`)).toBe(true);
  });

  it('an address relative to a page on this machine is this machine', async () => {
    const mock = noNetwork();
    const page = globalThis as unknown as { location?: { href: string } };
    try {
      page.location = { href: 'http://localhost:3000/chat' };
      await new SidecarClient({ url: '/sidecar', token: TOKEN }).health();
      expect(mock.mock.calls[0][1].headers.Authorization).toBe(`Bearer ${TOKEN}`);
      page.location = { href: 'http://local%68ost:3000/chat' };
      expect((await refusal(new SidecarClient({ url: '/sidecar', token: TOKEN }).health())).message).toMatch(/plain http/);
    } finally {
      delete page.location;
    }
  });

  it('a redirect a browser hides is still refused', async () => {
    const mock = vi.fn().mockImplementation(async () => {
      const hidden = new Response(null, { status: 200 });
      Object.defineProperty(hidden, 'type', { value: 'opaqueredirect' });
      return hidden;
    });
    globalThis.fetch = mock as unknown as typeof fetch;
    const client = new SidecarClient({ url: 'http://127.0.0.1:8877', token: TOKEN });
    const error = await refusal(inABrowser(() => client.health()));
    expect([error.status, /redirect/.test(error.message)]).toEqual([0, true]);
  });

  describe('the shared address cases', () => {
    const vector = JSON.parse(
      fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'sidecar-token-hosts', 'vector.json'), 'utf8'),
    ) as { cases: { url: string; thisMachine: boolean; nearby: boolean }[] };

    it.each(vector.cases.map((one) => [one.url, one.thisMachine, one.nearby] as const))('%s (this machine: %s, nearby: %s)', async (url, here, nearby) => {
      const secure = `https${url.slice('http'.length)}`;
      const mock = noNetwork();
      const plain = new SidecarClient({ url, token: TOKEN });
      if (nearby) await plain.health();
      else expect((await refusal(plain.health())).message).toMatch(/plain http/);
      await new SidecarClient({ url: secure, token: TOKEN }).health();
      const sent = mock.mock.calls.map((call) => call[1].headers.Authorization);
      expect(sent).toEqual(nearby ? [`Bearer ${TOKEN}`, `Bearer ${TOKEN}`] : [`Bearer ${TOKEN}`]);

      // A token from the saved file goes to this machine only, over http or https.
      const folder = path.join(process.env.HOME!, '.vouch');
      fs.mkdirSync(folder, { mode: 0o700, recursive: true });
      fs.writeFileSync(path.join(folder, 'sidecar-token'), `${TOKEN}\n`, { mode: 0o600 });
      const saved = noNetwork();
      await new SidecarClient({ url }).health();
      await new SidecarClient({ url: secure }).health();
      const savedSent = saved.mock.calls.map((call) => call[1].headers.Authorization);
      expect(savedSent).toEqual(here ? [`Bearer ${TOKEN}`, `Bearer ${TOKEN}`] : [undefined, undefined]);
    });
  });

  it('goes to another host over https', async () => {
    const mock = noNetwork();
    await new SidecarClient({ url: 'https://sidecar.example', token: TOKEN }).health();
    expect(mock.mock.calls[0][1].headers.Authorization).toBe(`Bearer ${TOKEN}`);
  });

  it.runIf(process.platform !== 'win32')('the saved token is for the sidecar on this machine', async () => {
    const folder = path.join(process.env.HOME!, '.vouch');
    fs.mkdirSync(folder, { mode: 0o700 });
    fs.writeFileSync(path.join(folder, 'sidecar-token'), `${TOKEN}\n`, { mode: 0o600 });
    const here = await serve();
    await new SidecarClient({ url: here.url }).sign(INTENT);
    expect(here.seen[0].token).toBe(`Bearer ${TOKEN}`);

    const mock = noNetwork();
    expect(await new SidecarClient({ url: 'http://sidecar.example:8877' }).sign(INTENT)).toEqual({ ready: true });
    expect(mock.mock.calls[0][1].headers.Authorization).toBeUndefined();

    noNetwork(401, 'missing bearer token\n');
    const error = await refusal(new SidecarClient({ url: 'http://sidecar.example:8877' }).sign(INTENT));
    expect(error.status).toBe(401);
    expect(error.message).toMatch(/missing bearer token.*sidecar-token.*only to a sidecar on this machine/);

    // Nor to another host over https.
    const secure = noNetwork();
    await new SidecarClient({ url: 'https://sidecar.example' }).health();
    expect(secure.mock.calls[0][1].headers.Authorization).toBeUndefined();
  });

  it.runIf(process.platform !== 'win32')("a token given in code wins, and '' means none", async () => {
    const folder = path.join(process.env.HOME!, '.vouch');
    fs.mkdirSync(folder, { mode: 0o700 });
    fs.writeFileSync(path.join(folder, 'sidecar-token'), 'saved-token\n', { mode: 0o600 });
    process.env.VOUCH_SIDECAR_TOKEN = '  from-environment  ';
    const sidecar = await serve();
    await new SidecarClient({ url: sidecar.url }).health();
    await new SidecarClient({ url: sidecar.url, token: ' given ' }).health();
    await new SidecarClient({ url: sidecar.url, token: '' }).health();
    await new SidecarClient({ url: sidecar.url, token: '   ' }).health();
    expect(sidecar.seen.map((one) => one.token)).toEqual(['Bearer from-environment', 'Bearer given', undefined, undefined]);
    // And so the advice of the refusal can be followed.
    const mock = noNetwork();
    await new SidecarClient({ url: 'http://10.0.0.5:8877', token: '' }).health();
    expect(mock.mock.calls[0][1].headers.Authorization).toBeUndefined();
  });
});

describe('addresses and tokens that cannot be used', () => {
  it.each([
    'file:///etc/hostname',
    'ftp://127.0.0.1/',
    '127.0.0.1:8877',
    'localhost:8877',
    'http://',
    'http://127.0.0.1:port',
    'http:///127.0.0.1:8877',
    'http:/127.0.0.1:8877',
    'http:127.0.0.1:8877',
    'https:///sidecar.example',
    'http:\\\\127.0.0.1:8877',
  ])('%s is not an address', async (url) => {
    const mock = noNetwork();
    for (const token of [TOKEN, '']) {
      const error = await refusal(new SidecarClient({ url, token }).health());
      expect(error.message).toMatch(/is not the address of a sidecar/);
    }
    expect(mock).not.toHaveBeenCalled();
  });

  it.each(['http://user:hunter2@127.0.0.1:8877', 'https://user:hunter2@sidecar.example', 'http://user:hunter2@127.0.0.1:port'])(
    'an address with a password in it is not shown',
    async (url) => {
      const mock = noNetwork();
      const error = await refusal(new SidecarClient({ url, token: TOKEN }).health());
      expect(error.message).toMatch(/address/);
      expect(error.message).not.toContain('hunter2');
      expect(mock).not.toHaveBeenCalled();
    },
  );

  it.each(['bad\r\nX-Extra: 1', 'bad\nline', 'caf\u00e9', 'a\u2028b', 'a\u0000b'])(
    'a token no header can hold is not shown',
    async (token) => {
      const sidecar = await serve();
      const error = await refusal(new SidecarClient({ url: sidecar.url, token }).sign(INTENT));
      expect(error.message).toMatch(/token/);
      expect(error.message).not.toContain(token);
      expect(sidecar.seen).toEqual([]);
    },
  );
});

describe('what stays as it was', () => {
  it('token: null finds the token, as leaving it out does', async () => {
    process.env.VOUCH_SIDECAR_TOKEN = TOKEN;
    const sidecar = await serve();
    await new SidecarClient({ url: sidecar.url, token: null }).health();
    expect(sidecar.seen.map((one) => one.token)).toEqual([`Bearer ${TOKEN}`]);
  });

  it('a refusal keeps its status and reason', async () => {
    const sidecar = await serve((r) => r.writeHead(403).end('outside the grant\n'));
    const error = await refusal(new SidecarClient({ url: sidecar.url, token: TOKEN }).sign(INTENT));
    expect([error.status, error.reason]).toEqual([403, 'outside the grant']);
  });

  it('a refusal with no words gets the usual ones', async () => {
    const sidecar = await serve((r) => r.writeHead(503).end());
    expect((await refusal(new SidecarClient({ url: sidecar.url }).health())).reason).toBe('Service Unavailable');
  });

  it('a path in the address is kept', async () => {
    const sidecar = await serve();
    await new SidecarClient({ url: `${sidecar.url}/agents/one/`, token: TOKEN }).health();
    expect(sidecar.seen[0].path).toBe('/agents/one/health');
  });

  it('an address relative to the page works in a browser page', async () => {
    const mock = noNetwork();
    const page = globalThis as unknown as { location?: { href: string }; document?: { baseURI: string } };
    page.location = { href: 'https://app.example/chat' };
    try {
      await new SidecarClient({ url: '/sidecar', token: TOKEN }).health();
      expect(mock.mock.calls[0][0]).toBe('https://app.example/sidecar/health');
      page.location = { href: 'http://app.example/chat' };
      expect((await refusal(new SidecarClient({ url: '/sidecar', token: TOKEN }).health())).message).toMatch(/plain http/);
      // A page can name another base for its addresses; fetch goes there.
      page.location = { href: 'https://app.example/chat' };
      page.document = { baseURI: 'http://other.example/' };
      expect((await refusal(new SidecarClient({ url: '/sidecar', token: TOKEN }).health())).message).toMatch(/plain http/);
      expect(mock).toHaveBeenCalledTimes(1);
    } finally {
      delete page.location;
      delete page.document;
    }
  });
});
