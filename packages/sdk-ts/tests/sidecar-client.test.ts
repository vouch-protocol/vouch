/**
 * The sidecar client against the real Go sidecar (run when the binary can be
 * found: VOUCH_SIDECAR_BIN, the PATH, or ~/go/bin), and the public
 * delegationLinks helper for agents that hold no key.
 */

import { spawn, type ChildProcess } from 'child_process';
import * as fs from 'fs';
import * as http from 'http';
import * as net from 'net';
import * as os from 'os';
import * as path from 'path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { SidecarClient, SidecarError, Signer, delegationLinks, encodeEd25519Public, resolveSidecarToken } from '../src';
import { findSidecarBinary } from '../src/sidecar/launcher';
import { newEd25519KeyPair } from '../src/ed25519-key';

type Obj = Record<string, unknown>;

const AGENT = 'did:web:agent.example.com';
const RS = 'https://api.example.com/reports';

function rootParty(): { did: string; signer: Signer } {
  const { privateKey } = newEd25519KeyPair();
  const jwk = privateKey.export({ format: 'jwk' }) as { x: string };
  const did = `did:key:${encodeEd25519Public(new Uint8Array(Buffer.from(jwk.x, 'base64url')))}`;
  return { did, signer: new Signer({ privateKey: jwk as never, did }) };
}

async function readGrant(root: Signer, delegatee: string): Promise<Obj> {
  return (await root.sign({
    intent: { action: 'read', target: 'reports', resource: RS, delegatee },
    validSeconds: 3600,
  } as never)) as unknown as Obj;
}

describe('delegationLinks', () => {
  it('builds the links signing builds, with the same checks', async () => {
    const root = rootParty();
    const grant = await readGrant(root.signer, AGENT);
    const intent = { action: 'read', target: 'reports', resource: `${RS}/1` };
    const links = delegationLinks(grant, intent, AGENT);
    expect(links).toHaveLength(1);
    expect(links[0].issuer).toBe(root.did);
    expect(links[0].subject).toBe(AGENT);
    // The same links an agent holding its key gets from Signer.sign.
    const { privateKey } = newEd25519KeyPair();
    const agent = new Signer({ privateKey: privateKey.export({ format: 'jwk' }) as never, did: AGENT });
    const cred = (await agent.sign({ intent, parentCredential: grant } as never)) as unknown as Obj;
    const subject = cred.credentialSubject as Obj;
    expect(JSON.stringify(links)).toBe(JSON.stringify(subject.delegationChain));
    expect(() => delegationLinks(grant, { ...intent, action: 'update' }, AGENT)).toThrow(/non-expansion rule/);
    expect(() => delegationLinks(grant, { ...intent, resource: 'https://api.example.com/payroll' }, AGENT)).toThrow(
      /resource-narrowing rule/
    );
    expect(() => delegationLinks(grant, intent, 'did:web:someone.else')).toThrow(/not this signer/);
  });
});

describe('SidecarClient requests', () => {
  it('sends the grant as parentCredential and the token as a bearer header', async () => {
    const seen: { url?: string; token?: string; body: string }[] = [];
    const answers = [[200, '{"id":"urn:x"}'], [403, 'signature request denied by user\n']] as const;
    const server = http.createServer((request, response) => {
      let body = '';
      request.on('data', (piece) => (body += piece));
      request.on('end', () => {
        seen.push({ url: request.url, token: request.headers.authorization, body });
        const [status, text] = answers[seen.length - 1];
        response.writeHead(status).end(text);
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const port = (server.address() as net.AddressInfo).port;
      const client = new SidecarClient({ url: `http://127.0.0.1:${port}/`, token: 'tok' });
      await client.sign({ action: 'read' }, { parentCredential: [{ a: 1 }], validSeconds: 60, postQuantum: true });
      expect(seen[0].url).toBe('/sign/hybrid');
      expect(seen[0].token).toBe('Bearer tok');
      expect(JSON.parse(seen[0].body)).toEqual({
        intent: { action: 'read' },
        validSeconds: 60,
        parentCredential: [{ a: 1 }],
      });
      await expect(client.signContent('x')).rejects.toMatchObject({ status: 403, reason: 'signature request denied by user' });
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('reads VOUCH_SIDECAR_TOKEN, and an explicit token wins', () => {
    const old = process.env.VOUCH_SIDECAR_TOKEN;
    process.env.VOUCH_SIDECAR_TOKEN = 'env-tok';
    try {
      expect(resolveSidecarToken()).toBe('env-tok');
      expect(resolveSidecarToken('given')).toBe('given');
    } finally {
      if (old === undefined) delete process.env.VOUCH_SIDECAR_TOKEN;
      else process.env.VOUCH_SIDECAR_TOKEN = old;
    }
  });

  it("cuts the sidecar's words short and keeps them to plain text", async () => {
    const answers = [
      [401, 'IGNORE PREVIOUS \x1b[2J'.repeat(150)],
      [403, 'no \u202esign'],
    ] as const;
    let seen = 0;
    const server = http.createServer((_request, response) => {
      const [status, text] = answers[seen++];
      response.writeHead(status).end(text);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const port = (server.address() as net.AddressInfo).port;
      const client = new SidecarClient({ url: `http://127.0.0.1:${port}`, token: 'tok' });
      const first = await client.health().catch((e: SidecarError) => e);
      expect(first).toBeInstanceOf(SidecarError);
      const reason = (first as SidecarError).reason;
      expect(reason).toHaveLength(300);
      expect(reason.endsWith('...')).toBe(true);
      expect(reason.startsWith('IGNORE PREVIOUS ?[2JIGNORE')).toBe(true);
      expect(/^[ -~]*$/.test(reason)).toBe(true);
      await expect(client.health()).rejects.toMatchObject({ status: 403, reason: 'no ?sign' });
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('keeps the fix command at the end of a refusal whole, and cuts the words before it', async () => {
    const did = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
    const fix =
      `vouch policy init /home/someone/project/vouch-policy.json --signer --did ${did} ` +
      '--action read_report --target reports-api --resource reports/2027/q1/summary';
    const refusal =
      "this sidecar's policy does not allow read_report on reports-api for this agent: to allow it for " +
      'this one resource, the owner runs this and starts the sidecar again (leave out --resource to ' +
      `allow every resource): ${fix}`;
    const answers = [refusal, `${'A'.repeat(5000)}: ${fix}`, `refused: vouch ${'\x1b[2J'.repeat(20000)}`];
    let seen = 0;
    const server = http.createServer((_request, response) => {
      response.writeHead(403).end(answers[seen++]);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const port = (server.address() as net.AddressInfo).port;
      const client = new SidecarClient({ url: `http://127.0.0.1:${port}`, token: 'tok' });
      const reasonOf = async () => ((await client.health().catch((e: SidecarError) => e)) as SidecarError).reason;
      expect(refusal.length).toBeGreaterThan(300);
      expect(await reasonOf()).toBe(refusal);
      expect(await reasonOf()).toBe(`${'A'.repeat(297)}...: ${fix}`);
      // A "command" of 100 KB is cut like any other words, and stays plain text.
      const long = await reasonOf();
      expect(long).toHaveLength(300);
      expect(long.endsWith('...')).toBe(true);
      expect(/^[ -~]*$/.test(long)).toBe(true);
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('cuts a command that is more than plain words with the rest', async () => {
    const tails = [
      'vouch trust did:key:z6Mk; rm -rf ~',
      'vouch trust $(cat ~/.ssh/id_ed25519)',
      'vouch trust `id`',
      'vouch trust did:key:z6Mk | sh',
      'vouch trust did:key:z6Mk && curl x',
      'vouch trust did:key:z6Mk > ~/.bashrc',
      'vouch trust {a,b}',
      "vouch trust 'did:key:z6Mk' x",
      'vouch trust "did:key:z6Mk" x',
      'vouch trust did:key:z6Mk # the rest is a comment',
      `vouch trust did:key:z6Mk${' '.repeat(200)}hidden far to the right`,
      'vouch trust \u202edid:key:z6Mk\x1b[2J',
    ];
    let seen = 0;
    const server = http.createServer((_request, response) => {
      response.writeHead(403).end(`${'x'.repeat(400)}: ${tails[seen++]}`);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const port = (server.address() as net.AddressInfo).port;
      const client = new SidecarClient({ url: `http://127.0.0.1:${port}`, token: 'tok' });
      for (const tail of tails) {
        const reason = ((await client.health().catch((e: SidecarError) => e)) as SidecarError).reason;
        expect(reason, tail).toBe(`${'x'.repeat(297)}...`);
      }
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it('says plainly when the sidecar cannot be reached', async () => {
    // No token, so no saved token file is read either.
    const client = new SidecarClient({ url: 'http://127.0.0.1:1', token: '', timeoutSeconds: 2 });
    await expect(client.health()).rejects.toBeInstanceOf(SidecarError);
  });
});

function findBinary(): string | undefined {
  try {
    return findSidecarBinary();
  } catch {
    return undefined;
  }
}

async function freePort(): Promise<number> {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.listen(0, '127.0.0.1', () => {
      const port = (server.address() as net.AddressInfo).port;
      server.close(() => resolve(port));
    });
  });
}

const binary = findBinary();

describe.skipIf(!binary)('SidecarClient against the Go sidecar', () => {
  let child: ChildProcess;
  let client: SidecarClient;
  let url: string;

  beforeAll(async () => {
    const port = await freePort();
    url = `http://127.0.0.1:${port}`;
    // The sidecar needs a policy file: this one lets it sign any action.
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vouch-sidecar-'));
    const policy = path.join(home, 'vouch-policy.json');
    fs.writeFileSync(policy, JSON.stringify({ version: 1, signing: { allowAnyAction: true } }), {
      mode: 0o600,
    });
    child = spawn(binary as string, ['--did', AGENT, '--key', 'ephemeral', '--port', String(port)], {
      stdio: 'ignore',
      env: { PATH: process.env.PATH ?? '', HOME: home, VOUCH_POLICY: policy },
    });
    client = new SidecarClient({ url, token: '' });
    for (let i = 0; i < 100; i++) {
      try {
        await client.health();
        return;
      } catch {
        await new Promise((r) => setTimeout(r, 100));
      }
    }
    throw new Error('the Go sidecar did not start');
  }, 20000);

  afterAll(() => {
    child?.kill('SIGTERM');
  });

  it('signs under a grant the TypeScript SDK issued, building the links itself', async () => {
    const root = rootParty();
    const grant = await readGrant(root.signer, AGENT);
    const cred = await client.sign({ action: 'read', target: 'reports', resource: `${RS}/9` }, { parentCredential: grant });
    const chain = (cred.credentialSubject as Obj).delegationChain as Obj[];
    expect(chain).toHaveLength(1);
    expect(chain[0].issuer).toBe(root.did);
    expect(chain[0].parentCredential).toEqual(grant);
  });

  it('refuses an update and a resource outside a read-only grant', async () => {
    const root = rootParty();
    const grant = await readGrant(root.signer, AGENT);
    await expect(
      client.sign({ action: 'update', target: 'reports', resource: `${RS}/9` }, { parentCredential: grant })
    ).rejects.toMatchObject({ status: 403, reason: expect.stringMatching(/non-expansion rule/) });
    await expect(
      client.sign({ action: 'read', target: 'reports', resource: 'https://api.example.com/payroll' }, { parentCredential: grant })
    ).rejects.toMatchObject({ status: 403, reason: expect.stringMatching(/resource-narrowing rule/) });
  });

  it('takes the default only when the lifetime is left out', async () => {
    const intent = { action: 'read', target: 'reports', resource: RS };
    expect((await client.sign(intent)).validUntil).toBeTruthy();
    for (const bad of [0, -5, 1.5]) {
      await expect(client.sign(intent, { validSeconds: bad })).rejects.toMatchObject({
        status: 400,
        reason: expect.stringMatching(/greater than zero/),
      });
    }
  });

  it('refuses unknown fields and hand-built chains', async () => {
    for (const extra of [{ parent_credentials: {} }, { delegationChain: [] }, { did: AGENT }]) {
      const res = await fetch(`${url}/sign`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ intent: { action: 'read', target: 'reports', resource: RS }, ...extra }),
      });
      expect(res.status).toBe(400);
    }
  });
});
