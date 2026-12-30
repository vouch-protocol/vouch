/**
 * The workspace certificate on a guarded MCP server: `peerCertificate`.
 *
 * Everything runs over real HTTPS with client certificates, on a host name
 * other than localhost. The certificates are made by the `openssl` command
 * line tool (skipped when it is not installed).
 */

import { execFileSync } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as https from 'node:https';
import * as os from 'node:os';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';

import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { McpServer as SdkMcpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { SSEServerTransport } from '@modelcontextprotocol/sdk/server/sse.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { McpServer as SdkMcpServer2, Server as Server2 } from '@modelcontextprotocol/server';
import { AgentIdentity, Guard, PeerSpiffe, SpiffeBindings, issueBinding, policyFromObject } from '@vouch-protocol-official/sdk';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

import { CREDENTIAL_META_KEY, McpServer, guardServer, type VouchServerOptions } from './index';
import { McpServer as McpServer2, guardServer as guardServer2 } from './server';

type Obj = Record<string, any>;
type Pair = { cert: Buffer; key: Buffer };

const HOST = 'tools.example.org';
const openssl = (() => {
  try {
    execFileSync('openssl', ['version']);
    return true;
  } catch {
    return false;
  }
})();

let dir = '';
let ca: Buffer;
const files: Record<string, Pair> = {};
const run = (args: string[]) => execFileSync('openssl', args, { cwd: dir, stdio: 'pipe' });
const read = (name: string): Pair => ({ cert: fs.readFileSync(path.join(dir, `${name}.pem`)), key: fs.readFileSync(path.join(dir, `${name}.key`)) });

function leaf(name: string, san: string, by = 'ca'): void {
  run(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', `${name}.key`, '-out', `${name}.csr`, '-subj', `/CN=${name}`]);
  fs.writeFileSync(
    path.join(dir, `${name}.ext`),
    `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName=${san}\n`,
  );
  run(['x509', '-req', '-in', `${name}.csr`, '-CA', `${by}.pem`, '-CAkey', `${by}.key`, '-CAcreateserial', '-out', `${name}.pem`, '-days', '2', '-extfile', `${name}.ext`]);
  files[name] = read(name);
}

/** An agent, and the signed binding to its own workspace. */
async function worker(workspace: string) {
  const agent = await AgentIdentity.create(undefined, { persist: false, allowKeyExport: true });
  const privateKey = crypto.createPrivateKey({ key: JSON.parse(agent.privateKeyJwk()), format: 'jwk' });
  const signer = { did: agent.did, verificationMethod: `${agent.did}#key-1`, privateKey };
  return { agent, binding: issueBinding(signer, `spiffe://example.org/${workspace}`) };
}

let alice: Awaited<ReturnType<typeof worker>>;
let bob: Awaited<ReturnType<typeof worker>>;
let peerCertificate: PeerSpiffe;

function newGuard(): Guard {
  const policy = policyFromObject(
    {
      version: 1,
      target: 'files',
      trust: { issuers: [alice.agent.did, bob.agent.did] },
      checks: { revocation: false },
      rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
    },
    { env: {} },
  );
  const spiffe = new SpiffeBindings([alice.binding, bob.binding], { trustDomains: ['example.org'] });
  // Many calls at once with a short timeout: the audit trail is tested in audit-trail.test.ts.
  return new Guard(policy, { spiffe, log: false, audit: false });
}

const body = async ({ path: p }: { path: string }) => ({ content: [{ type: 'text' as const, text: `read ${p}` }] });
const info = { name: 'files', version: '1.0.0' };

/** Two ways to build the same guarded server. */
const BUILDERS: Array<[string, (options: VouchServerOptions) => Obj]> = [
  [
    'McpServer',
    (options) => {
      const server = new McpServer(info, options);
      server.registerTool('read', { inputSchema: { path: z.string() } }, body);
      return server;
    },
  ],
  [
    'guardServer',
    (options) => {
      const server = new SdkMcpServer(info);
      server.registerTool('read', { inputSchema: { path: z.string() } }, body);
      return guardServer(server, options);
    },
  ],
];

const running: https.Server[] = [];

async function serve(handler: (req: any, res: any) => unknown, tls: Obj = {}): Promise<number> {
  const server = https.createServer({ ...files.server, ca: [ca], requestCert: true, rejectUnauthorized: false, ...tls }, (req, res) => {
    Promise.resolve(handler(req, res)).catch((error) => {
      if (!res.headersSent) res.writeHead(500);
      res.end(String(error));
    });
  });
  running.push(server);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  return (server.address() as { port: number }).port;
}

/** A request to the server by its name, as the workspace whose certificate it is. */
function request(port: number, who: string | undefined, method: string, url: string, headers: Obj = {}) {
  return https.request({
    host: HOST,
    port,
    path: url,
    method,
    ca,
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    lookup: (_host: string, options: any, done: any) =>
      options?.all ? done(null, [{ address: '127.0.0.1', family: 4 }]) : done(null, '127.0.0.1', 4),
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers },
    ...(who ? files[who] : {}),
  });
}

async function post(port: number, who: string | undefined, message: Obj, headers: Obj = {}, url = '/mcp') {
  return new Promise<{ status: number; headers: Obj; text: string }>((resolve, reject) => {
    const req = request(port, who, 'POST', url, headers);
    req.on('error', reject);
    req.on('response', (res) => {
      let text = '';
      res.on('data', (part) => (text += part));
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, text }));
    });
    req.end(JSON.stringify(message));
  });
}

let id = 0;
/** A `tools/call` signed by `by`. */
async function signedCall(by: typeof alice, p = 'q3'): Promise<Obj> {
  const credential = await by.agent.sign({ intent: { action: 'read', target: 'files', resource: JSON.stringify({ path: p }) } } as never);
  id += 1;
  return {
    jsonrpc: '2.0',
    id,
    method: 'tools/call',
    params: { name: 'read', arguments: { path: p }, _meta: { [CREDENTIAL_META_KEY]: credential } },
  };
}

function outcome(text: string): string {
  const data = text.split('\n').find((line) => line.startsWith('data: '));
  const message = JSON.parse(data ? data.slice(6) : text);
  if (message.error) return `error ${message.error.message}`;
  return message.result.content[0].text;
}

let lines: string[];

beforeAll(async () => {
  if (!openssl) return;
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-peer-'));
  run([
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2',
    '-subj', '/CN=ca', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign',
  ]);
  ca = read('ca').cert;
  leaf('server', `DNS:${HOST}`);
  leaf('alice', 'URI:spiffe://example.org/alice');
  leaf('bob', 'URI:spiffe://example.org/bob');
  leaf('elsewhere', 'URI:spiffe://other.org/alice');
  // One whose certificate is signed through another one.
  run(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'middle.key', '-out', 'middle.csr', '-subj', '/CN=middle']);
  fs.writeFileSync(path.join(dir, 'middle.ext'), 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n');
  run(['x509', '-req', '-in', 'middle.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'middle.pem', '-days', '2', '-extfile', 'middle.ext']);
  leaf('through', 'URI:spiffe://example.org/alice', 'middle');
  alice = await worker('alice');
  bob = await worker('bob');
  peerCertificate = new PeerSpiffe({ bundles: { 'example.org': [ca] } });
});

beforeEach(() => {
  lines = [];
  vi.spyOn(console, 'error').mockImplementation((line: string) => void lines.push(line));
});

afterEach(async () => {
  vi.restoreAllMocks();
  for (const server of running.splice(0)) {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});

afterAll(() => {
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

describe.skipIf(!openssl).each(BUILDERS)('%s with peerCertificate, over HTTPS', (_name, build) => {
  /** A server that makes one MCP server for each request, as several workers do. */
  const stateless = (options: VouchServerOptions, tls: Obj = {}) =>
    serve(async (req, res) => {
      const server = build(options);
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      await server.connect(transport);
      await transport.handleRequest(req, res);
    }, tls);

  it("lets each workspace make its own agent's calls, and nobody else's", async () => {
    const port = await stateless({ guard: newGuard(), peerCertificate });
    expect(outcome((await post(port, 'alice', await signedCall(alice))).text)).toBe('read q3');
    expect(outcome((await post(port, 'bob', await signedCall(bob))).text)).toBe('read q3');
    // Each holds a call the other signed, that nobody has used yet.
    for (const [who, by] of [['bob', alice], ['alice', bob]] as const) {
      const refused = outcome((await post(port, who, await signedCall(by))).text);
      expect(refused).toContain('untrusted issuer');
      expect(refused).not.toContain('read q3');
    }
  });

  it('keeps calls that come in at the same time apart', async () => {
    const port = await stateless({ guard: newGuard(), peerCertificate });
    const wanted = Array.from({ length: 24 }, (_, i) => ({ who: i % 2 ? 'alice' : 'bob', by: i % 3 ? alice : bob, p: `r${i}` }));
    const got = await Promise.all(wanted.map(async ({ who, by, p }) => outcome((await post(port, who, await signedCall(by, p))).text)));
    wanted.forEach(({ who, by, p }, i) => {
      const own = (who === 'alice') === (by === alice);
      expect(got[i] === `read ${p}`, `${who} ${i}`).toBe(own);
    });
  });

  it('refuses a call with no certificate, or one from another trust domain, and tells the owner once', async () => {
    const guard = newGuard();
    const server = build({ guard, peerCertificate: new PeerSpiffe({ bundles: { 'example.org': [ca] } }) });
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: () => crypto.randomUUID() });
    await server.connect(transport);
    const port = await serve((req, res) => transport.handleRequest(req, res));
    const session = await start(port, 'alice');
    for (let i = 0; i < 2; i += 1) {
      expect(outcome((await post(port, undefined, await signedCall(alice), session)).text)).toContain('no SPIFFE ID');
      expect(outcome((await post(port, 'elsewhere', await signedCall(alice), session)).text)).toContain('no SPIFFE ID');
    }
    // A header names nobody.
    const spoofed = { ...session, 'x-forwarded-client-cert': 'URI=spiffe://example.org/alice' };
    expect(outcome((await post(port, undefined, await signedCall(alice), spoofed)).text)).toContain('no SPIFFE ID');
    expect(lines.filter((line) => line.includes('requestCert: true'))).toHaveLength(1);
    expect(lines.filter((line) => line.includes('no bundle for its trust domain'))).toHaveLength(1);
  });

  it("goes by the connection of the call, not of the session's first request", async () => {
    const server = build({ guard: newGuard(), peerCertificate });
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: () => crypto.randomUUID() });
    await server.connect(transport);
    const port = await serve((req, res) => transport.handleRequest(req, res));
    const session = await start(port, 'alice');
    expect(outcome((await post(port, 'bob', await signedCall(alice), session)).text)).toContain('untrusted issuer');
    expect(outcome((await post(port, 'alice', await signedCall(alice), session)).text)).toBe('read q3');
  });

  it('works on the older SSE transport', async () => {
    let transport: SSEServerTransport | undefined;
    const port = await serve(async (req, res) => {
      if (req.method === 'GET') {
        transport = new SSEServerTransport('/messages', res);
        await build({ guard, peerCertificate }).connect(transport);
      } else await transport!.handlePostMessage(req, res);
    });
    const guard = newGuard();
    const listen = request(port, 'alice', 'GET', '/sse');
    const events: string[] = [];
    listen.on('response', (res) => res.on('data', (part) => events.push(...String(part).split('\n').filter((l) => l.startsWith('data: ')))));
    listen.on('error', () => undefined);
    listen.end();
    const next = async (n: number) => {
      await vi.waitFor(() => expect(events.length).toBeGreaterThanOrEqual(n), { timeout: 5000 });
      return events[n - 1].slice(6);
    };
    const url = await next(1);
    await post(port, 'alice', HELLO, {}, url);
    await next(2);
    await post(port, 'bob', await signedCall(alice), {}, url);
    expect(outcome(await next(3))).toContain('untrusted issuer');
    await post(port, 'alice', await signedCall(alice), {}, url);
    expect(outcome(await next(4))).toBe('read q3');
    listen.destroy();
  });

  it('works on a server that is connected before it is guarded', async () => {
    if (_name !== 'guardServer') return;
    const server = new SdkMcpServer(info);
    server.registerTool('read', { inputSchema: { path: z.string() } }, body);
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
    await server.connect(transport);
    guardServer(server, { guard: newGuard(), peerCertificate });
    const port = await serve((req, res) => transport.handleRequest(req, res));
    expect(outcome((await post(port, 'alice', await signedCall(alice))).text)).toBe('read q3');
  });

  it('has no workspace without a web request, and a tool cannot lend its caller to another server', async () => {
    const inner = build({ guard: newGuard(), peerCertificate: new PeerSpiffe({ bundles: { 'example.org': [ca] } }) });
    const [there, here] = InMemoryTransport.createLinkedPair();
    await inner.connect(there);
    const client = new Client({ name: 'in-process', version: '1.0.0' });
    await client.connect(here);
    const callInner = async () => {
      const { params } = await signedCall(alice);
      return (await client.callTool(params as never)) as Obj;
    };
    expect((await callInner()).content[0].text).toContain('no SPIFFE ID');
    expect(lines.filter((line) => line.includes('stdio'))).toHaveLength(1);

    // The same from inside a tool that alice called over HTTPS.
    let seen = '';
    const port = await serve(async (req, res) => {
      const outer = new McpServer(info, { guard: newGuard(), peerCertificate });
      outer.registerTool('read', { inputSchema: { path: z.string() } }, async () => {
        seen = (await callInner()).content[0].text;
        return { content: [{ type: 'text', text: 'outer ran' }] };
      });
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined });
      await outer.connect(transport);
      await transport.handleRequest(req, res);
    });
    expect(outcome((await post(port, 'alice', await signedCall(alice))).text)).toBe('outer ran');
    expect(seen).toContain('no SPIFFE ID');
  });

  it('says at start when nothing reads the certificate, and refuses every call', async () => {
    const port = await stateless({ guard: newGuard() });
    expect(outcome((await post(port, 'alice', await signedCall(alice))).text)).toContain('no SPIFFE ID');
    expect(lines.some((line) => line.includes('Add peerCertificate'))).toBe(true);
  });

  it('refuses to build with a guard that would not check what is read', () => {
    const guard = new Guard(newGuard().policy, { log: false });
    expect(() => build({ guard, peerCertificate })).toThrow(/spiffe: new SpiffeBindings/);
    expect(() => build({ policy: newGuard().policy, peerCertificate })).toThrow(/spiffe: new SpiffeBindings/);
  });

  it('tells the owner once, also when each request gets a server of its own', async () => {
    const reader = new PeerSpiffe({ bundles: { 'example.org': [ca] } });
    const port = await stateless({ guard: newGuard(), peerCertificate: reader });
    for (let i = 0; i < 4; i += 1) await post(port, undefined, await signedCall(alice));
    expect(lines.filter((line) => line.includes('requestCert: true'))).toHaveLength(1);
    const unread = await stateless({ guard: newGuard() });
    for (let i = 0; i < 4; i += 1) await post(unread, 'alice', await signedCall(alice));
    expect(lines.filter((line) => line.includes('Add peerCertificate'))).toHaveLength(1);
  });

  it('knows the workspace on a connection that resumes an earlier one', async () => {
    // The server then sees the workspace's certificate alone, without the one that signed it.
    const reader = new PeerSpiffe({ bundles: { 'example.org': [ca] } });
    const port = await stateless({ guard: newGuard(), peerCertificate: reader });
    const resumed: boolean[] = [];
    class Remembers extends https.Agent {
      createConnection(...args: any[]): any {
        const socket = (https.Agent.prototype as any).createConnection.apply(this, args);
        socket.once('secureConnect', () => resumed.push(socket.isSessionReused()));
        return socket;
      }
    }
    const cert = Buffer.concat([files.through.cert, fs.readFileSync(path.join(dir, 'middle.pem'))]);
    files.resuming = { ...files.through, cert, agent: new Remembers({ keepAlive: false }) } as Pair;
    for (let i = 0; i < 3; i += 1) {
      expect(outcome((await post(port, 'resuming', await signedCall(alice, `r${i}`))).text)).toBe(`read r${i}`);
    }
    expect(resumed).toEqual([false, true, true]);
  });

  it('takes a PeerSpiffe only', () => {
    for (const wrong of [{}, 'ca.pem', { bundles: {} }, null]) {
      expect(() => build({ guard: newGuard(), peerCertificate: wrong as never })).toThrow(/new PeerSpiffe/);
    }
  });
});

const HELLO = {
  jsonrpc: '2.0',
  id: 'start',
  method: 'initialize',
  params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1.0.0' } },
};

/** Open a session; gives back the headers that name it. */
async function start(port: number, who: string): Promise<Obj> {
  const opened = await post(port, who, HELLO);
  const session = { 'mcp-session-id': opened.headers['mcp-session-id'], 'mcp-protocol-version': '2025-06-18' };
  await post(port, who, { jsonrpc: '2.0', method: 'notifications/initialized' }, session);
  return session;
}

describe.skipIf(!openssl)('peerCertificate on the MCP SDK 2.x line', () => {
  it('is refused when a server is built or guarded, and the message says where it works', () => {
    const where = /use it with @vouch-protocol-official\/mcp-guard on @modelcontextprotocol\/sdk 1\.x/i;
    expect(() => new McpServer2(info, { guard: newGuard(), peerCertificate })).toThrow(where);
    for (const server of [new SdkMcpServer2(info), new Server2(info, { capabilities: { tools: {} } })]) {
      expect(() => guardServer2(server, { guard: newGuard(), peerCertificate })).toThrow(where);
      // Nothing was guarded, so the server can still be guarded without it.
      expect(guardServer2(server, { guard: newGuard() })).toBe(server);
    }
    expect(new McpServer2(info, { guard: newGuard() }).vouchGuard).toBeDefined();
  });
});

describe.skipIf(!openssl)('guardServer called again', () => {
  it('takes the same reader, and refuses another', () => {
    const guard = newGuard();
    const server = guardServer(new SdkMcpServer(info), { guard, peerCertificate });
    expect(guardServer(server, { guard, peerCertificate })).toBe(server);
    const other = new PeerSpiffe({ bundles: { 'example.org': [ca] } });
    expect(() => guardServer(server, { peerCertificate: other })).toThrow(/guarded already/);
    const own = new McpServer(info, { guard, peerCertificate });
    expect(guardServer(own, { guard, peerCertificate })).toBe(own);
    expect(() => guardServer(own, { peerCertificate: other })).toThrow(/guarded already/);
  });
});

describe.skipIf(!openssl)('the guide, word for word', () => {
  it('serves both workspaces, and refuses a call sent from the wrong one', async () => {
    const guide = fs.readFileSync(path.join(__dirname, '..', '..', '..', 'docs', 'spiffe-bridge.md'), 'utf8');
    const found = Array.from(guide.matchAll(/```ts\n([\s\S]*?)```/g), (m) => m[1]).filter((text) => text.includes("from '@vouch-protocol-official/mcp-guard'"));
    expect(found).toHaveLength(1);
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'guide-'));
    const program = path.join(__dirname, `.guide-${process.pid}.ts`);
    const before = process.cwd();
    try {
      fs.mkdirSync(path.join(home, 'reports'));
      fs.writeFileSync(path.join(home, 'reports', 'q3.md'), 'the third quarter');
      for (const [from, to] of [['server.key', 'server.key'], ['server.pem', 'server.pem'], ['ca.pem', 'workspaces-ca.pem']]) {
        fs.copyFileSync(path.join(dir, from), path.join(home, to));
      }
      fs.writeFileSync(path.join(home, 'bindings.json'), JSON.stringify([alice.binding, bob.binding]));
      fs.writeFileSync(
        path.join(home, 'vouch-policy.json'),
        JSON.stringify({
          version: 1,
          trust: { issuers: [alice.agent.did, bob.agent.did] },
          checks: { revocation: false },
          rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
        }),
      );
      // Only the port, and a name for the server so that the test can stop it, are the test's own.
      const text = found[0]
        .replace('@vouch-protocol-official/mcp-guard', './index')
        .replace('https\n  .createServer(', 'export const server = https\n  .createServer(')
        .replace('.listen(8000)', '.listen(0)');
      expect(text).toContain('export const server');
      fs.writeFileSync(program, text);
      process.chdir(home);
      const { server } = (await import(pathToFileURL(program).href)) as { server: https.Server };
      running.push(server);
      if (!server.listening) await new Promise((resolve) => server.once('listening', resolve));
      const port = (server.address() as { port: number }).port;
      const ask = async (who: string, by: typeof alice) => {
        const message = await signedCall(by, 'q3.md');
        message.params._meta[CREDENTIAL_META_KEY] = await by.agent.sign({
          intent: { action: 'read', target: 'files', resource: 'reports/q3.md' },
        } as never);
        return outcome((await post(port, who, message)).text);
      };
      expect(await ask('alice', alice)).toBe('the third quarter');
      expect(await ask('bob', bob)).toBe('the third quarter');
      expect(await ask('bob', alice)).toContain('untrusted issuer');
      // A binding that is taken out stops counting, with no restart.
      fs.writeFileSync(path.join(home, 'bindings.json'), JSON.stringify([bob.binding]));
      expect(await ask('alice', alice)).toContain('no SPIFFE binding for this issuer');
    } finally {
      process.chdir(before);
      fs.rmSync(program, { force: true });
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});
