/**
 * The shared cases in test-vectors/http-call, played through checkRequest.
 *
 * Each request is turned into a web-standard `Request` the way the module
 * comment of src/guard/http.ts tells Express and node:http code to: the URL is
 * built from the Host header and the target the router read, and a target that
 * the URL parser reads differently is refused before the guard (a 400). A
 * request that a `Request` cannot hold at all is refused there too. Such a case
 * must be one the Python guard refuses as well.
 */
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { beforeEach, describe, expect, it, vi } from 'vitest';

import {
  AgentIdentity,
  Guard,
  MemoryReplayStore,
  PeerSpiffe,
  SpiffeBindings,
  checkRequest,
  issueBinding,
  policyFromObject,
  signerVerificationMethod,
  statusFor,
} from '../src';
import type { TlsSocketLike } from '../src/spiffe';
import { useRealPostQuantumDefaults } from './pq-defaults-helper';

// The package's real defaults: both keys, both proofs, both checked.
useRealPostQuantumDefaults();

const vector = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'http-call', 'vector.json'), 'utf8'),
);

interface VectorCase {
  name: string;
  request: {
    method: string;
    scheme: string;
    target: string;
    headers: [string, string][];
    body: string | null;
    server: { host: string; port: number };
    routePath?: string;
    bodyFails?: boolean;
  };
  credential: string;
  peer: { chain: string[] | null } | null;
  sign: string;
  allow: string[];
  route: { resource: string | null; params: Record<string, string>; bindBody: boolean; amount?: string; bodyHasNoAmount?: boolean; bodyCredential?: boolean };
  amount?: number;
  sent?: number;
  expect: { allowed: boolean; reason?: string; detail?: string | null; status?: number; lookedInBody?: boolean };
}

const BODY_LESS = ['GET', 'HEAD'];

/** The request as Express or node:http glue hands it over, or undefined when the glue or a `Request` refuses it. */
function asRequest(c: VectorCase, credential: string): Request | undefined {
  const { request } = c;
  const hosts = request.headers.filter(([name]) => name.toLowerCase() === 'host').map(([, value]) => value);
  if (hosts.length > 1) return undefined; // node:http joins nothing here: it refuses two Host headers itself
  const defaultPort = request.scheme === 'https' ? 443 : 80;
  const host =
    hosts.length === 1
      ? hosts[0]
      : request.server.port === defaultPort
        ? request.server.host
        : `${request.server.host}:${request.server.port}`;
  const target = new URL(request.target, 'http://localhost');
  if (target.pathname + target.search !== request.target) return undefined;
  const headers = new Headers();
  for (const [name, value] of request.headers) {
    if (name.toLowerCase() !== 'host') headers.append(name, value);
  }
  headers.set('host', host);
  const copies = c.credential === 'header' ? 1 : c.credential === 'twice' ? 2 : 0;
  for (let i = 0; i < copies; i++) headers.append('Vouch-Credential', credential);
  if (c.credential === 'long') headers.append('Vouch-Credential', 'x'.repeat(vector.maxBytes + 1));
  const method = request.method.toUpperCase();
  const bytes = request.body === null ? undefined : new TextEncoder().encode(request.body.replace('@credential@', credential));
  const body = request.bodyFails ? breaksOff(bytes) : bytes;
  try {
    if (body !== undefined && BODY_LESS.includes(method)) return undefined; // a `Request` cannot hold it
    const init: RequestInit & { duplex?: 'half' } = { method: request.method, headers };
    if (body !== undefined) init.body = body;
    if (body instanceof ReadableStream) init.duplex = 'half';
    return new Request(`${request.scheme}://${host}${request.target}`, init);
  } catch {
    return undefined;
  }
}

/** A body that gives `bytes` and then fails, as when the client goes away. */
function breaksOff(bytes: Uint8Array | undefined): ReadableStream<Uint8Array> {
  let given = false;
  return new ReadableStream({
    pull(controller) {
      if (!given && bytes !== undefined) controller.enqueue(bytes);
      else controller.error(new Error('the client went away'));
      given = true;
    },
  });
}

/** What Node gives for `socket.getPeerCertificate(true)` once its TLS layer verified the chain. */
function verifiedSocket(pems: string[] | null): TlsSocketLike {
  type Detailed = { raw: Uint8Array; issuerCertificate?: Detailed };
  let first: Detailed | undefined;
  let last: Detailed | undefined;
  for (const pem of pems ?? []) {
    const one: Detailed = { raw: new Uint8Array(new crypto.X509Certificate(pem).raw) };
    if (last) last.issuerCertificate = one;
    else first = one;
    last = one;
  }
  return { encrypted: true, authorized: pems !== null, getPeerCertificate: () => first ?? null };
}

beforeEach(() => {
  vi.spyOn(console, 'error').mockImplementation(() => undefined);
  vi.spyOn(console, 'warn').mockImplementation(() => undefined);
});

describe('http-call vector', () => {
  const cases = vector.cases as VectorCase[];

  it('has the shared cases, with client certificates among them', () => {
    expect(cases.length).toBeGreaterThanOrEqual(60);
    expect(cases.filter((c) => c.peer !== null).length).toBeGreaterThanOrEqual(6);
  });

  for (const c of cases) {
    it(c.name, async () => {
      const agent = await AgentIdentity.create(undefined, { persist: false, allowKeyExport: true });
      // A case with a client certificate binds the agent to its workload. The
      // binding here carries the Ed25519 proof alone, so there the agent signs
      // with Ed25519 alone and the guard opts out of post-quantum. Every other
      // case pins both keys and carries both proofs.
      const workload = c.peer !== null;
      const pins = {
        [agent.did]: {
          ed25519: await agent.signer.getPublicKeyMultikey(),
          mldsa: agent.signer.publicKeyMLDSAMultikey(),
        },
      };
      const policy = policyFromObject(
        {
          version: 1,
          target: vector.target,
          trust: workload ? { issuers: [agent.did] } : { issuers: [agent.did], keys: pins },
          rules: [{ did: agent.did, allow: c.allow.map((resource) => ({ action: '*', resource })) }],
          checks: { revocation: false },
          credential: workload
            ? { maxBytes: vector.maxBytes, requirePostQuantum: false }
            : { maxBytes: vector.maxBytes },
        },
        { env: {} },
      );
      let spiffe: SpiffeBindings | undefined;
      if (c.peer !== null) {
        const privateKey = crypto.createPrivateKey({ key: JSON.parse(agent.privateKeyJwk()), format: 'jwk' });
        const binding = issueBinding(
          { did: agent.did, verificationMethod: signerVerificationMethod(agent.did), privateKey },
          vector.peer.spiffeId,
          { validSeconds: 3600, postQuantum: false },
        );
        spiffe = new SpiffeBindings([binding]);
      }
      const guard = new Guard(policy, { replayStore: new MemoryReplayStore(), spiffe, log: false, audit: false });
      const credential = JSON.stringify(
        await agent.sign({ action: vector.action, target: vector.target, resource: c.sign, postQuantum: !workload, amount: c.amount }),
      );
      // The guard reads the URL the client asked for, and the glue above gives
      // it whole. A router that was handed another path is the glue's to refuse.
      const path = c.request.target.split('?')[0];
      const routed = c.request.routePath;
      // Some routers keep an escaped slash.
      const seen = () => [path, path.replace(/%(?=2f)/gi, '%25')].map(decodeURIComponent);
      if (routed !== undefined && !seen().some((one) => one.endsWith(routed))) {
        expect(c.expect.allowed).toBe(false);
        return;
      }
      if (c.expect.allowed && c.request.body !== null && BODY_LESS.includes(c.request.method.toUpperCase())) {
        return; // a `Request` cannot hold it, and the glue in guard/http.ts refuses it
      }
      const answer = async () => {
        const request = asRequest(c, credential);
        return request === undefined
          ? undefined
          : checkRequest(guard, request, {
              action: vector.action,
              resource: c.route.resource ?? undefined,
              params: c.route.params,
              bindBody: c.route.bindBody,
              amount: c.route.amount,
              bodyHasNoAmount: c.route.bodyHasNoAmount,
              bodyCredential: c.route.bodyCredential,
              peerCertificate:
                c.peer === null
                  ? undefined
                  : { socket: verifiedSocket(c.peer.chain), peer: new PeerSpiffe({ bundles: vector.peer.bundles }) },
            });
      };
      for (let i = 1; i < (c.sent ?? 1); i++) expect((await answer())?.allowed).toBe(true);
      const decision = await answer();
      if (decision === undefined) {
        expect(c.expect.allowed).toBe(false);
        return;
      }
      expect(decision.allowed, `${decision.reason} ${decision.detail}`).toBe(c.expect.allowed);
      if (decision.allowed) expect(decision.lookedInBody).toBe(c.expect.lookedInBody);
      if (decision.allowed || c.expect.reason === undefined) return;
      expect([decision.reason, decision.detail ?? null, statusFor(decision)]).toEqual([
        c.expect.reason,
        c.expect.detail ?? null,
        c.expect.status,
      ]);
    });
  }

  for (const { resource, works } of vector.templates as { resource: string; works: boolean }[]) {
    it(`${works ? 'takes' : 'refuses'} a route with the resource ${resource}`, async () => {
      const policy = policyFromObject(
        {
          version: 1,
          target: vector.target,
          trust: { issuers: ['did:web:example.org'] },
          rules: [{ did: '*', allow: [{ action: '*', resource: '**' }] }],
        },
        { env: {} },
      );
      const guard = new Guard(policy, { replayStore: new MemoryReplayStore(), log: false, audit: false });
      const names = [...resource.matchAll(/\w+/g)].map(([name]) => [name, 'x']);
      const asked = checkRequest(guard, new Request('https://api.example/items'), {
        action: vector.action,
        resource,
        params: Object.fromEntries(names),
      });
      if (works) expect((await asked).reason).toBe('no credential');
      else await expect(asked).rejects.toThrow(/resource template/);
    });
  }
});
