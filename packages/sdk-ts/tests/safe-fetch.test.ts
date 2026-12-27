/**
 * The careful fetcher only reaches public addresses (as vouch.ssrf does): IP
 * literals that are not globally routable and localhost are refused before
 * anything is sent, every DNS answer must be public, and the connection goes
 * to the checked address.
 */
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as https from 'https';
import * as os from 'os';
import * as path from 'path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import {
  connectAndRead,
  isPublicAddress,
  MAX_DOCUMENT_VALUES,
  MAX_LIST_VALUES,
  parseFetched,
  safeFetchJson,
  SafeFetchError,
} from '../src/safe-fetch';

describe('public addresses', () => {
  const notPublic = [
    '0.0.0.0', '10.1.2.3', '100.64.0.1', '127.0.0.1', '127.255.255.254', '169.254.169.254', '172.16.0.1',
    '172.31.255.255', '192.0.0.8', '192.0.2.1', '192.168.1.1', '198.18.0.1', '198.51.100.7', '203.0.113.9',
    '224.0.0.1', '240.0.0.1', '255.255.255.255',
    '::', '::1', 'fe80::1', 'fc00::1', 'fd12:3456::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1',
    '::ffff:7f00:1', '64:ff9b::a00:1', '2002:7f00:1::', '2002:a00:1::1', '2001:db8::1', '2001::1', '100::1',
    'fec0::1', '::127.0.0.1', 'not-an-ip', '', '1.2.3', '256.1.1.1',
  ];
  const isPublic = ['8.8.8.8', '1.1.1.1', '93.184.216.34', '2606:4700:4700::1111', '2a00:1450:4001::200e',
    '::ffff:8.8.8.8', '2002:808:808::1'];
  for (const ip of notPublic) it(`refuses ${ip || '(empty)'}`, () => expect(isPublicAddress(ip)).toBe(false));
  for (const ip of isPublic) it(`accepts ${ip}`, () => expect(isPublicAddress(ip)).toBe(true));
});

describe('the fetcher refuses non-public targets before sending anything', () => {
  for (const url of [
    'https://127.0.0.1:8443/admin',
    'https://169.254.169.254/latest/meta-data/',
    'https://[::1]/x',
    'https://[::ffff:127.0.0.1]/x',
    'https://10.0.0.5/internal',
    'https://0x7f.1/x',
    'https://2130706433/x',
    'https://localhost/x',
    'https://api.localhost/x',
    'http://example.com/x',
    'https://user:pw@example.com/x',
  ]) {
    it(url, async () => {
      await expect(safeFetchJson(url, { lookup: async () => [{ address: '8.8.8.8', family: 4 }] })).rejects.toThrow(
        SafeFetchError
      );
    });
  }

  it('refuses a name whose answers include a non-public address', async () => {
    for (const answers of [
      [{ address: '10.0.0.1', family: 4 }],
      [{ address: '8.8.8.8', family: 4 }, { address: '127.0.0.1', family: 4 }],
      [{ address: '::1', family: 6 }],
      [],
    ]) {
      await expect(safeFetchJson('https://issuer.example/status', { lookup: async () => answers })).rejects.toThrow(
        SafeFetchError
      );
    }
  });

  it('error text never repeats the target', async () => {
    try {
      await safeFetchJson('https://secret-internal.example/x', { lookup: async () => [{ address: '10.9.9.9', family: 4 }] });
    } catch (e) {
      expect((e as Error).message).not.toMatch(/secret|10\.9/);
    }
  });
});

describe('a document of a great many small values', () => {
  const document = (values: number) =>
    new TextEncoder().encode(`{"id":"did:web:a.example","note":[${Array(values).fill('[]').join(',')}]}`);

  it('holds so many and no more', () => {
    for (const strict of [true, false]) {
      for (const most of [MAX_LIST_VALUES, MAX_DOCUMENT_VALUES]) {
        expect(parseFetched(document(most / 2 - 10), strict, most)).toHaveProperty('id');
        expect(() => parseFetched(document(most / 2 + 10), strict, most)).toThrow(/too many values/);
      }
      expect(() => parseFetched(document(MAX_DOCUMENT_VALUES), strict)).toThrow(/too many values/);
      const long = new TextEncoder().encode(`{"encodedList":"${'a'.repeat(1_000_000)}"}`);
      expect(parseFetched(long, strict)).toHaveProperty('encodedList');
    }
  });
});

describe('connecting to the checked address', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-tls-'));
  const haveOpenssl = spawnSync('openssl', ['version']).status === 0;
  let server: https.Server | undefined;
  let port = 0;
  let cert = '';

  beforeAll(async () => {
    if (!haveOpenssl) return;
    const r = spawnSync('openssl', [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
      '-subj', '/CN=issuer.example', '-addext', 'subjectAltName=DNS:issuer.example',
      '-keyout', path.join(dir, 'key.pem'), '-out', path.join(dir, 'cert.pem'),
    ]);
    if (r.status !== 0) return;
    cert = fs.readFileSync(path.join(dir, 'cert.pem'), 'utf8');
    server = https.createServer({ key: fs.readFileSync(path.join(dir, 'key.pem')), cert }, (req, res) => {
      if (req.url === '/close') {
        // A body that ends only when the connection closes.
        req.socket.end('HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{"a":1}');
        return;
      }
      if (req.url === '/chunked') {
        res.writeHead(200);
        res.write('{"a":');
        res.end('1}');
        return;
      }
      if (req.url === '/big') {
        res.writeHead(200);
        res.end('x'.repeat(5000));
      } else if (req.url === '/redirect') {
        res.writeHead(302, { location: 'https://127.0.0.1/' });
        res.end();
      } else {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ host: req.headers.host }));
      }
    });
    await new Promise<void>((ok) => server!.listen(0, '127.0.0.1', () => ok()));
    port = (server.address() as { port: number }).port;
  });
  afterAll(() => {
    server?.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('reads from the address it was given, naming the host for TLS', async () => {
    if (!server) return;
    const u = new URL(`https://issuer.example:${port}/doc`);
    const body = await connectAndRead(u, 'issuer.example', '127.0.0.1', 4, 5000, 1024, { ca: cert });
    expect(JSON.parse(Buffer.from(body).toString())).toEqual({ host: `issuer.example:${port}` });
  });

  it('refuses a redirect and a body over the cap', async () => {
    if (!server) return;
    const read = (p: string, cap: number) =>
      connectAndRead(new URL(`https://issuer.example:${port}${p}`), 'issuer.example', '127.0.0.1', 4, 5000, cap, {
        ca: cert,
      });
    await expect(read('/redirect', 1024)).rejects.toThrow(/did not answer 200/);
    await expect(read('/big', 1024)).rejects.toThrow(/larger than the limit/);
  });

  it('takes a log or a status list only when the answer says where it ends', async () => {
    if (!server) return;
    const read = (p: string, framed: boolean) =>
      connectAndRead(
        new URL(`https://issuer.example:${port}${p}`),
        'issuer.example',
        '127.0.0.1',
        4,
        5000,
        1024,
        { ca: cert },
        undefined,
        framed
      ).then((b) => Buffer.from(b).toString());
    await expect(read('/close', true)).rejects.toThrow('the answer has no Content-Length and is not chunked');
    await expect(read('/close', false)).resolves.toBe('{"a":1}');
    await expect(read('/chunked', true)).resolves.toBe('{"a":1}');
    await expect(read('/doc', true)).resolves.toContain('issuer.example');
  });
});
