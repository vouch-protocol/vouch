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
  };
  credential: string;
  peer: { chain: string[] | null } | null;
  sign: string;
  allow: string[];
  route: { resource: string | null; params: Record<string, string>; bindBody: boolean };
  expect: { allowed: boolean; reason?: string; detail?: string | null; status?: number };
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
  const method = request.method.toUpperCase();
  const body = request.body === null ? undefined : new TextEncoder().encode(request.body);
  try {
    if (body !== undefined && BODY_LESS.includes(method)) return undefined; // a `Request` cannot hold it
    return new Request(`${request.scheme}://${host}${request.target}`, {
      method: request.method,
      headers,
      body: BODY_LESS.includes(method) ? undefined : body,
    });
  } catch {
    return undefined;
  }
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
        await agent.sign({ action: vector.action, target: vector.target, resource: c.sign, postQuantum: !workload }),
      );
      const request = asRequest(c, credential);
      if (request === undefined) {
        expect(c.expect.allowed).toBe(false);
        return;
      }
      const decision = await checkRequest(guard, request, {
        action: vector.action,
        resource: c.route.resource ?? undefined,
        params: c.route.params,
        bindBody: c.route.bindBody,
        peerCertificate:
          c.peer === null
            ? undefined
            : { socket: verifiedSocket(c.peer.chain), peer: new PeerSpiffe({ bundles: vector.peer.bundles }) },
      });
      expect(decision.allowed, `${decision.reason} ${decision.detail}`).toBe(c.expect.allowed);
      if (decision.allowed) return;
      expect([decision.reason, decision.detail ?? null, statusFor(decision)]).toEqual([
        c.expect.reason,
        c.expect.detail ?? null,
        c.expect.status,
      ]);
    });
  }
});
