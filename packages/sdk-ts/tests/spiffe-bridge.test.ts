/**
 * The SPIFFE bridge in TypeScript: the SPIFFE ID of an mTLS peer, the signed
 * binding (byte for byte the shared vector), the guard option, and the HTTP
 * adapter that reads the peer from the TLS connection. Adversarial by
 * default: a certificate the TLS layer did not verify, two SPIFFE SANs, a
 * trust domain that is not listed, a spoofed header, no TLS at all.
 *
 * The TLS cases run a real https server and client with certificates made by
 * the `openssl` command line tool (skipped when it is not installed).
 */

import { execFileSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as https from 'https';
import * as os from 'os';
import * as path from 'path';

import { afterAll, beforeAll, describe, expect, test, vi } from 'vitest';

import {
  AgentIdentity,
  Guard,
  MemoryReplayStore,
  PeerSpiffe,
  PolicyError,
  REASON_SVID_UNAVAILABLE,
  REASON_SVID_UNTRUSTED,
  SpiffeBindings,
  SpiffeError,
  checkRequest,
  decodeMultikey,
  issueBinding,
  parseSpiffeId,
  peerSpiffeIdFromCertificate,
  peerSpiffeIdFromSocket,
  type PeerSpiffeOptions,
  type TlsSocketLike,
  policyFromObject,
  verifyBinding,
  Signer,
  generateIdentity,
} from '../src';
import {
  DETAIL_BINDING_INVALID,
  DETAIL_MISMATCH,
  DETAIL_NO_BINDING,
  DETAIL_NO_PEER,
  DETAIL_PEER_MALFORMED,
  DETAIL_TRUST_DOMAIN,
} from '../src/spiffe';
import { DETAIL_NO_WORKSPACE_CHECK } from '../src/guard/engine';
import { generateMLDSAKeyPair } from '../src/data-integrity-hybrid';
import { withRealDefaults } from './pq-defaults-helper';
import { newEd25519KeyPair } from '../src/ed25519-key';

const PEER = 'spiffe://example.org/ns/prod/sa/agent';
const OTHER = 'spiffe://example.org/ns/prod/sa/intruder';
const NOW = new Date('2026-12-01T12:00:00Z');
const TARGET = 'files';

const vector = JSON.parse(
  fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'spiffe', 'binding.json'), 'utf8'),
);

function privateKeyFromSeed(seed: Buffer): crypto.KeyObject {
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  return crypto.createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

async function agent() {
  const a = await AgentIdentity.create(undefined, { persist: false, allowKeyExport: true });
  const privateKey = crypto.createPrivateKey({ key: JSON.parse(a.privateKeyJwk()), format: 'jwk' });
  return { a, did: a.did, signer: { did: a.did, verificationMethod: `${a.did}#key-1`, privateKey } };
}

function guardWith(did: string, spiffe: SpiffeBindings | undefined, store = new MemoryReplayStore()) {
  const policy = policyFromObject(
    {
      version: 1,
      target: TARGET,
      trust: { issuers: [did] },
      checks: { revocation: false },
      rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
    },
    { env: {} },
  );
  return new Guard(policy, { replayStore: store, spiffe, log: false });
}

const intent = (resource = 'reports/q3') => ({ action: 'read', target: TARGET, resource });

// ---------------------------------------------------------------------------
// SPIFFE IDs and the binding
// ---------------------------------------------------------------------------

describe('SPIFFE IDs', () => {
  test.each(['spiffe://example.org', PEER, 'spiffe://a-b_c.d/x.y-z_1'])('%s parses', (value) => {
    expect(parseSpiffeId(value).trustDomain).toMatch(/\./);
  });

  test.each([
    '',
    'spiffe:/example.org/x',
    'SPIFFE://example.org/x',
    'https://example.org/x',
    'spiffe://Example.org/x',
    'spiffe://example.org/x/',
    'spiffe://example.org//x',
    'spiffe://example.org/./x',
    'spiffe://example.org/../x',
    'spiffe://example.org:8443/x',
    'spiffe://user@example.org/x',
    'spiffe://example.org/x?q=1',
    'spiffe://example.org/x#f',
    'spiffe://example.org/x y',
    'spiffe:///x',
    `spiffe://example.org/${'a'.repeat(2100)}`,
    null,
    42,
  ])('%s is refused', (value) => {
    expect(() => parseSpiffeId(value)).toThrow(SpiffeError);
  });
});

describe('the binding', () => {
  test('issues the shared vector byte for byte, and verifies it', () => {
    const signer = {
      did: vector.did,
      verificationMethod: vector.verificationMethod,
      privateKey: privateKeyFromSeed(Buffer.from(vector.ed25519Seed, 'base64')),
    };
    const made = issueBinding(signer, vector.spiffeId, {
      now: new Date(vector.now),
      validSeconds: vector.lifetimeSeconds,
      credentialId: vector.credentialId,
    });
    expect(made).toEqual(vector.binding);
    expect(verifyBinding(vector.binding, { now: NOW })).toMatchObject({ valid: true, spiffeId: vector.spiffeId });
  });

  test('a binding signed by another key, a tampered one, and an expired one are refused', async () => {
    const one = await agent();
    const two = await agent();
    const good = issueBinding(one.signer, PEER, { now: NOW });
    expect(verifyBinding(good, { now: NOW }).valid).toBe(true);
    // Another key signs while claiming the first agent's DID.
    const forged = issueBinding({ ...one.signer, privateKey: two.signer.privateKey }, PEER, { now: NOW });
    expect(verifyBinding(forged, { now: NOW }).reason).toBe('binding_signature_invalid');
    // Edited after signing.
    const edited = JSON.parse(JSON.stringify(good));
    edited.credentialSubject.spiffeId = OTHER;
    expect(verifyBinding(edited, { now: NOW }).reason).toBe('binding_signature_invalid');
    const late = new Date(NOW.getTime() + 3 * 24 * 3600 * 1000);
    expect(verifyBinding(good, { now: late }).reason).toBe('binding_expired');
    const early = new Date(NOW.getTime() - 3600 * 1000);
    expect(verifyBinding(good, { now: early }).reason).toBe('binding_not_yet_valid');
    expect(verifyBinding(good, { now: NOW, trustDomains: ['other.org'] }).reason).toBe('trust_domain_not_accepted');
  });

  test('the method it names is one of its agent\'s', () => {
    // test-vectors/spiffe/binding-methods.json, which every SDK reads.
    const file = path.join(__dirname, '..', '..', '..', 'test-vectors', 'spiffe', 'binding-methods.json');
    const methods = JSON.parse(fs.readFileSync(file, 'utf8'));
    const publicKey = decodeMultikey(methods.publicKey).rawKey;
    const key = crypto.createPublicKey({
      key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(publicKey).toString('base64url') },
      format: 'jwk',
    });
    expect(methods.cases.length).toBeGreaterThanOrEqual(12);
    for (const c of methods.cases) {
      const check = verifyBinding(c.binding, { publicKey: key, now: new Date(methods.now) });
      expect([check.valid, check.reason ?? null], c.name).toEqual([c.valid, c.reason]);
    }
  });

  test('a binding whose proof or issuer holds text that is not valid Unicode is malformed', async () => {
    const one = await agent();
    const good = issueBinding(one.signer, PEER, { now: NOW }) as Record<string, any>;
    for (const field of ['verificationMethod', 'proofPurpose', 'cryptosuite']) {
      const bad = JSON.parse(JSON.stringify(good));
      bad.proof[field] = `${bad.proof[field]}\ud800`;
      expect(verifyBinding(bad, { now: NOW }), field).toMatchObject({ valid: false, reason: 'binding_malformed' });
    }
    const bad = JSON.parse(JSON.stringify(good));
    bad.issuer = `${one.did}\ud800`;
    bad.credentialSubject.id = bad.issuer;
    bad.proof.verificationMethod = `${bad.issuer}#key-1`;
    expect(verifyBinding(bad, { now: NOW })).toMatchObject({ valid: false, reason: 'binding_malformed' });
  });

  test('it speaks for its own agent only, and is shaped as a binding', async () => {
    const one = await agent();
    const good = issueBinding(one.signer, PEER, { now: NOW }) as Record<string, any>;
    const other = JSON.parse(JSON.stringify(good));
    other.credentialSubject.id = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
    expect(verifyBinding(other, { now: NOW }).reason).toBe('binding_names_another_agent');
    expect(verifyBinding('nope').reason).toBe('binding_malformed');
    expect(verifyBinding({ ...good, type: ['VerifiableCredential'] }).reason).toBe('binding_malformed');
    expect(() => issueBinding(one.signer, 'spiffe://example.org', { now: NOW })).toThrow(SpiffeError);
    expect(() => issueBinding(one.signer, PEER, { validSeconds: 31 * 24 * 3600 })).toThrow(RangeError);
    expect(() => issueBinding(one.signer, PEER, { validSeconds: 0 })).toThrow(RangeError);
  });
});

// ---------------------------------------------------------------------------
// Two proofs
// ---------------------------------------------------------------------------

describe('a binding with two proofs', () => {
  const did = 'did:web:agent.example';
  const call = { action: 'read', resource: 'reports/q3', peerSpiffeId: PEER };

  /** An agent that signs its calls with both keys, its DID document and a guard for it. */
  async function site() {
    const keys = await generateIdentity('agent.example');
    const mldsa = generateMLDSAKeyPair();
    const signer = new Signer({ mldsaKey: mldsa, privateKey: keys.privateKeyJwk, did });
    const privateKey = crypto.createPrivateKey({ key: JSON.parse(keys.privateKeyJwk), format: 'jwk' });
    const publicKey = crypto.createPublicKey({ key: JSON.parse(keys.publicKeyJwk), format: 'jwk' });
    const bindingSigner = { did, verificationMethod: `${did}#key-1`, privateKey, mldsaSecretKey: mldsa.secretKey };
    const methods = [await signer.getPublicKeyMultikey(), signer.publicKeyMLDSAMultikey()].map((publicKeyMultibase, i) => ({
      id: `${did}#key-${i + 1}`, type: 'Multikey', controller: did, publicKeyMultibase,
    }));
    const document = { id: did, verificationMethod: methods, assertionMethod: methods.map((m) => m.id) };
    const policy = policyFromObject(
      {
        version: 1,
        target: TARGET,
        trust: { issuers: [did] },
        checks: { revocation: false },
        rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
      },
      { env: {} },
    );
    const ask = async (bindings: unknown[], spiffeBinding?: unknown) =>
      new Guard(policy, {
        replayStore: new MemoryReplayStore(),
        didFetch: async () => JSON.parse(JSON.stringify(document)),
        spiffe: new SpiffeBindings(bindings, { acceptPresented: true }),
        log: false,
      }).check(await signer.signPostQuantum(intent()), { ...call, spiffeBinding });
    return { bindingSigner, publicKey, mldsa, ask };
  }

  test('issueBinding signs both by default, and verifyBinding wants both', async () => {
    const { bindingSigner, publicKey, mldsa } = await site();
    await withRealDefaults(async () => {
      const binding = issueBinding(bindingSigner, PEER) as any;
      expect(binding.proof.map((p: any) => p.cryptosuite)).toEqual(['eddsa-jcs-2022', 'mldsa44-jcs-2024']);
      expect(binding.proof.map((p: any) => p.verificationMethod)).toEqual([`${did}#key-1`, `${did}#key-2`]);
      const check = (b: unknown, more = {}) => verifyBinding(b, { publicKey, mldsaPublicKey: mldsa.publicKey, ...more });
      expect(check(binding)).toMatchObject({ valid: true });
      const cut = { ...binding, proof: binding.proof[0] };
      const refused = { valid: false, reason: 'binding_signature_invalid' };
      expect(check(cut)).toMatchObject(refused);
      expect(check(binding, { mldsaPublicKey: generateMLDSAKeyPair().publicKey })).toMatchObject(refused);
      expect(check(binding, { mldsaPublicKey: undefined })).toMatchObject(refused);
      expect(check(binding, { mldsaPublicKey: undefined, requirePostQuantum: false })).toMatchObject({ valid: true });
      expect(() => check(binding, { mldsaPublicKey: 'uAAAA' })).toThrow(TypeError);
      expect(() => issueBinding({ ...bindingSigner, mldsaSecretKey: undefined }, PEER)).toThrow('postQuantum: false');
      const held = { did, verificationMethod: `${did}#key-1`, sign: () => new Uint8Array(64) };
      expect(() => issueBinding(held, PEER)).toThrow('postQuantum: false');
    });
  });

  test('both proofs count at a guard, loaded or sent with the call; less does not', async () => {
    const { bindingSigner, ask } = await site();
    const good = issueBinding(bindingSigner, PEER, { postQuantum: true }) as any;
    const cut = { ...good, proof: good.proof[0] };
    const otherKey = issueBinding({ ...bindingSigner, mldsaSecretKey: generateMLDSAKeyPair().secretKey }, PEER, { postQuantum: true });
    expect(await ask([good])).toMatchObject({ allowed: true });
    expect(await ask([], good)).toMatchObject({ allowed: true });
    for (const bad of [cut, otherKey]) {
      expect(await ask([bad])).toMatchObject({ allowed: false, detail: DETAIL_BINDING_INVALID });
      expect(await ask([], bad)).toMatchObject({ allowed: false, detail: DETAIL_BINDING_INVALID });
    }
  });

  test('bindings check the ML-DSA key of each call again', async () => {
    const { bindingSigner, mldsa } = await site();
    const held = new SpiffeBindings([issueBinding(bindingSigner, PEER, { postQuantum: true })], {
      keyResolver: () => crypto.createPublicKey(bindingSigner.privateKey),
    });
    const asked = (issuerMldsaKey?: Uint8Array) => held.refusal(did, PEER, { postQuantum: true, issuerMldsaKey });
    expect(asked(mldsa.publicKey)).toBeUndefined();
    expect(asked(generateMLDSAKeyPair().publicKey)).toBe(DETAIL_BINDING_INVALID);
    expect(asked(mldsa.publicKey)).toBeUndefined();
    expect(asked()).toBe(DETAIL_BINDING_INVALID);
  });
});

// ---------------------------------------------------------------------------
// The guard option
// ---------------------------------------------------------------------------

describe('the guard option', () => {
  test('only the workload the issuer is bound to is accepted', async () => {
    const one = await agent();
    const bindings = new SpiffeBindings([issueBinding(one.signer, PEER)], { trustDomains: ['example.org'] });
    const call = { action: 'read', resource: 'reports/q3' };
    const g = guardWith(one.did, bindings);
    expect((await g.check(await one.a.sign(intent()), { ...call, peerSpiffeId: PEER })).allowed).toBe(true);
    const cases: Array<[string | undefined, string]> = [
      [undefined, DETAIL_NO_PEER],
      ['not a spiffe id', DETAIL_PEER_MALFORMED],
      ['spiffe://evil.org/ns/prod/sa/agent', DETAIL_TRUST_DOMAIN],
      [OTHER, DETAIL_MISMATCH],
    ];
    for (const [peer, detail] of cases) {
      const d = await g.check(await one.a.sign(intent()), { ...call, peerSpiffeId: peer });
      expect([d.allowed, d.reason, d.detail]).toEqual([false, 'untrusted issuer', detail]);
    }
  });

  test('an agent with no binding, or only an expired one, is refused; a refusal does not use the credential up', async () => {
    const one = await agent();
    const two = await agent();
    const stale = new SpiffeBindings([issueBinding(one.signer, PEER, { now: new Date('2020-01-01T00:00:00Z') })]);
    const call = { action: 'read', resource: 'reports/q3' };
    const g1 = guardWith(one.did, stale);
    const credential = await one.a.sign(intent());
    expect((await g1.check(credential, { ...call, peerSpiffeId: PEER })).detail).toBe(DETAIL_BINDING_INVALID);
    const g2 = guardWith(two.did, new SpiffeBindings([issueBinding(one.signer, PEER)]));
    expect((await g2.check(await two.a.sign(intent()), { ...call, peerSpiffeId: PEER })).detail).toBe(DETAIL_NO_BINDING);
    // The refused credential is still unused: the same one passes with a good binding.
    const store = new MemoryReplayStore();
    const g3 = guardWith(one.did, new SpiffeBindings([issueBinding(one.signer, PEER)]), store);
    const again = await one.a.sign(intent());
    expect((await g3.check(again, { ...call, peerSpiffeId: OTHER })).allowed).toBe(false);
    expect((await g3.check(again, { ...call, peerSpiffeId: PEER })).allowed).toBe(true);
  });

  test('a binding that comes with the call counts only when the bindings accept presented ones', async () => {
    const one = await agent();
    const presented = issueBinding(one.signer, PEER);
    const call = { action: 'read', resource: 'reports/q3', peerSpiffeId: PEER, spiffeBinding: presented };
    const off = guardWith(one.did, new SpiffeBindings([]));
    expect((await off.check(await one.a.sign(intent()), call)).detail).toBe(DETAIL_NO_BINDING);
    const on = guardWith(one.did, new SpiffeBindings([], { acceptPresented: true }));
    expect((await on.check(await one.a.sign(intent()), call)).allowed).toBe(true);
  });

  test('a binding that comes with the call does not count when the policy requires a post-quantum suite', async () => {
    // A did:web issuer whose post-quantum key is published, not pinned, and
    // requirePostQuantum off: requireSuites alone asks for the post-quantum proof.
    const did = 'did:web:agent.example';
    const keys = await generateIdentity('agent.example');
    const signer = new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: keys.privateKeyJwk, did });
    const ed25519 = await signer.getPublicKeyMultikey();
    const document = {
      '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'],
      id: did,
      verificationMethod: [
        { id: `${did}#key-1`, type: 'Multikey', controller: did, publicKeyMultibase: ed25519 },
        { id: `${did}#key-2`, type: 'Multikey', controller: did, publicKeyMultibase: signer.publicKeyMLDSAMultikey() },
      ],
      assertionMethod: [`${did}#key-1`, `${did}#key-2`],
    };
    const bindingSigner = {
      did,
      verificationMethod: `${did}#key-1`,
      privateKey: crypto.createPrivateKey({ key: JSON.parse(keys.privateKeyJwk), format: 'jwk' }),
    };
    const presented = issueBinding(bindingSigner, PEER);
    const call = { action: 'read', resource: 'reports/q3', peerSpiffeId: PEER, spiffeBinding: presented };
    const policy = policyFromObject(
      {
        version: 1,
        target: TARGET,
        trust: { issuers: [did] },
        credential: { requireSuites: ['eddsa-jcs-2022', 'mldsa44-jcs-2024'] },
        checks: { revocation: false },
        rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
      },
      { env: {} },
    );
    const g = new Guard(policy, {
      replayStore: new MemoryReplayStore(),
      didFetch: async () => JSON.parse(JSON.stringify(document)),
      spiffe: new SpiffeBindings([], {
        acceptPresented: true,
        keyResolver: () => crypto.createPublicKey({ key: JSON.parse(keys.publicKeyJwk), format: 'jwk' }),
      }),
      log: false,
    });
    const d = await g.check(await signer.signPostQuantum({ intent: intent() }), call);
    expect(d.allowed).toBe(false);
    expect(d.reason).toBe('untrusted issuer');
  });

  test('a guard without the option takes a call that names no workspace, and the option must be a SpiffeBindings', async () => {
    const one = await agent();
    const g = guardWith(one.did, undefined);
    expect((await g.check(await one.a.sign(intent()), { action: 'read', resource: 'reports/q3' })).allowed).toBe(true);
    expect(() => guardWith(one.did, {} as unknown as SpiffeBindings)).toThrow(PolicyError);
  });
});

// ---------------------------------------------------------------------------
// The peer certificate
// ---------------------------------------------------------------------------

const openssl = (() => {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
})();

let dir = '';
const files: Record<string, { cert: Buffer; key: Buffer }> = {};
let ca: Buffer;
let otherCa: Buffer;
let fedCa: Buffer;
let trust: PeerSpiffeOptions;

function run(args: string[]) {
  execFileSync('openssl', args, { cwd: dir, stdio: 'ignore' });
}

function authority(name: string): { cert: Buffer } {
  run([
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes',
    '-keyout', `${name}.key`, '-out', `${name}.pem`, '-subj', `/CN=${name}`, '-days', '2',
    '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign',
  ]);
  return { cert: fs.readFileSync(path.join(dir, `${name}.pem`)) };
}

function leaf(name: string, issuer: string, san: string, extra = 'basicConstraints=CA:FALSE', usage: string | null = 'keyUsage=digitalSignature') {
  run(['req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', `${name}.key`, '-out', `${name}.csr`, '-subj', `/CN=${name}`]);
  fs.writeFileSync(path.join(dir, `${name}.ext`), `${extra}\n${usage ?? ''}\nextendedKeyUsage=serverAuth,clientAuth\n${san ? `subjectAltName=${san}\n` : ''}`);
  run(['x509', '-req', '-in', `${name}.csr`, '-CA', `${issuer}.pem`, '-CAkey', `${issuer}.key`, '-CAcreateserial', '-out', `${name}.pem`, '-days', '2', '-extfile', `${name}.ext`]);
  files[name] = { cert: fs.readFileSync(path.join(dir, `${name}.pem`)), key: fs.readFileSync(path.join(dir, `${name}.key`)) };
}

let server: https.Server;
let port = 0;
const seen: Array<{ socket: any; headers: Record<string, string | string[] | undefined> }> = [];

beforeAll(async () => {
  if (!openssl) return;
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'spiffe-ts-'));
  ca = authority('ca').cert;
  otherCa = authority('rogue').cert;
  // A federated partner whose CA the server also trusts for TLS.
  fedCa = authority('fed').cert;
  trust = { bundles: { 'example.org': [ca] } };
  // An intermediate under the example.org CA, and a workload below it.
  leaf('inter', 'ca', '', 'basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign');
  leaf('good', 'ca', `URI:${PEER}`);
  leaf('two', 'ca', `URI:${PEER},URI:${OTHER}`);
  leaf('evil', 'ca', 'URI:spiffe://evil.org/ns/prod/sa/agent');
  leaf('dnsonly', 'ca', 'DNS:agent.example.org');
  leaf('rogueleaf', 'rogue', `URI:${PEER}`);
  leaf('caleaf', 'ca', `URI:${PEER}`, 'basicConstraints=CA:TRUE');
  leaf('viainter', 'inter', `URI:${PEER}`);
  files.viainter.cert = Buffer.concat([files.viainter.cert, files.inter.cert]);
  leaf('fedleaf', 'fed', `URI:${PEER}`);
  leaf('nousage', 'ca', `URI:${PEER}`, 'basicConstraints=CA:FALSE', null);
  leaf('certsign', 'ca', `URI:${PEER}`, 'basicConstraints=CA:FALSE', 'keyUsage=digitalSignature,keyCertSign');
  leaf('serverside', 'ca', 'DNS:localhost');
  server = https.createServer(
    {
      key: files.serverside.key,
      cert: files.serverside.cert,
      ca: [ca, fedCa],
      requestCert: true,
      rejectUnauthorized: false,
    },
    (req, res) => {
      seen.push({ socket: req.socket, headers: req.headers });
      res.end('ok');
    },
  );
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as { port: number }).port;
});

afterAll(async () => {
  if (server) await new Promise((resolve) => server.close(resolve));
  if (dir) fs.rmSync(dir, { recursive: true, force: true });
});

/** Call the server (with a client certificate, or none) and give back what it saw. */
async function connect(who?: string, headers: Record<string, string> = {}) {
  const before = seen.length;
  await new Promise<void>((resolve, reject) => {
    const req = https.request(
      {
        host: '127.0.0.1',
        port,
        path: '/charge',
        method: 'GET',
        headers,
        ca,
        servername: 'localhost',
        checkServerIdentity: () => undefined,
        ...(who ? { key: files[who].key, cert: files[who].cert } : {}),
      },
      (res) => {
        res.resume();
        res.on('end', resolve);
      },
    );
    req.on('error', reject);
    req.end();
  });
  return seen[before];
}


describe.skipIf(!openssl)('reading the peer from a real TLS connection', () => {
  test('a certificate the TLS layer verified gives its SPIFFE ID', async () => {
    const got = await connect('good');
    expect(got.socket.authorized).toBe(true);
    expect(peerSpiffeIdFromSocket(got.socket, trust)).toBe(PEER);
  });

  test('a certificate from a CA the server does not trust is not read', async () => {
    const got = await connect('rogueleaf');
    expect(got.socket.authorized).toBe(false);
    expect(() => peerSpiffeIdFromSocket(got.socket, trust)).toThrowError(/svid_untrusted/);
    // The certificate is there and says the right thing: only the verdict stops it.
    expect(got.socket.getPeerCertificate().raw.length).toBeGreaterThan(0);
  });

  test('two SPIFFE URI SANs, no URI SAN, a CA leaf and a wrong trust domain are refused', async () => {
    for (const who of ['two', 'dnsonly', 'caleaf', 'evil']) {
      const got = await connect(who);
      expect(got.socket.authorized, who).toBe(true);
      expect(() => peerSpiffeIdFromSocket(got.socket, trust), who).toThrow(SpiffeError);
    }
    const evil = await connect('evil');
    expect(() => peerSpiffeIdFromSocket(evil.socket, trust)).toThrowError(/trust_domain_not_accepted/);
  });

  test('no client certificate gives no ID, with the reason Python and Go give', async () => {
    const got = await connect();
    expect(() => peerSpiffeIdFromSocket(got.socket, trust)).toThrowError(/svid_unavailable/);
  });

  test('a federated partner CA the server trusts for TLS cannot mint IDs for another trust domain', async () => {
    const got = await connect('fedleaf');
    // The TLS layer accepts it (the server trusts both CAs), and it names example.org.
    expect(got.socket.authorized).toBe(true);
    expect(() => peerSpiffeIdFromSocket(got.socket, trust)).toThrowError(/svid_untrusted/);
    // The partner's own trust domain would accept its own CA.
    const both = { bundles: { 'example.org': [ca], 'partner.example': [fedCa] } };
    expect(() => peerSpiffeIdFromSocket(got.socket, both)).toThrowError(/svid_untrusted/);
  });

  test('a workload below an intermediate is accepted when the chain reaches its own trust domain bundle', async () => {
    const got = await connect('viainter');
    expect(got.socket.authorized).toBe(true);
    expect(peerSpiffeIdFromSocket(got.socket, trust)).toBe(PEER);
    expect(() => peerSpiffeIdFromSocket(got.socket, { bundles: { 'example.org': [otherCa] } })).toThrowError(/svid_untrusted/);
  });

  test('a leaf with no key usage, or one that may sign certificates, is refused like in Python and Go', async () => {
    for (const who of ['nousage', 'certsign']) {
      const got = await connect(who);
      expect(got.socket.authorized, who).toBe(true);
      // No digitalSignature is malformed; a leaf that may sign certificates is not trusted (Python's verdicts).
      expect(() => peerSpiffeIdFromSocket(got.socket, trust), who).toThrowError(who === 'nousage' ? /svid_malformed/ : /svid_untrusted/);
    }
  });

  test('no trust bundle, or a bundle with no CA, refuses to build', () => {
    expect(() => new PeerSpiffe({ bundles: {} })).toThrow(TypeError);
    expect(() => new PeerSpiffe({ bundles: { 'example.org': [] } })).toThrow(TypeError);
    expect(() => new PeerSpiffe({ bundles: new Map() })).toThrow(TypeError);
    expect(() => new PeerSpiffe({ bundles: { 'Not A Domain': [ca] } })).toThrow(TypeError);
    expect(() => new PeerSpiffe({ bundles: { 'example.org': [files.good.cert] } })).toThrow(TypeError);
    expect(() => new PeerSpiffe(undefined as never)).toThrow(TypeError);
  });

  test('a DER length written in a longer form than needed is refused', () => {
    const der = new crypto.X509Certificate(files.good.cert).raw;
    expect(peerSpiffeIdFromCertificate(der, trust)).toBe(PEER);
    // Rewrite the outer SEQUENCE length (30 82 hh ll) as 30 83 00 hh ll: same value, longer form.
    expect(der[0]).toBe(0x30);
    expect(der[1]).toBe(0x82);
    const padded = Buffer.concat([Buffer.from([0x30, 0x83, 0x00]), der.subarray(2)]);
    expect(() => peerSpiffeIdFromCertificate(padded, trust)).toThrowError(/svid_malformed/);
  });

  test('the guard adapter: only the verified certificate counts, never a header', async () => {
    const one = await agent();
    const bindings = new SpiffeBindings([issueBinding(one.signer, PEER)], { trustDomains: ['example.org'] });
    const g = guardWith(one.did, bindings);
    const decide = async (who: string | undefined, headers: Record<string, string> = {}) => {
      const got = await connect(who, headers);
      const credential = JSON.stringify(await one.a.sign(intent('GET https://svc.example/charge')));
      const request = new Request('https://svc.example/charge', {
        method: 'GET',
        headers: { 'Vouch-Credential': credential, ...headers },
      });
      return checkRequest(g, request, {
        action: 'read',
        resource: 'GET https://svc.example/charge',
        peerCertificate: { socket: got.socket, peer: new PeerSpiffe(trust) },
      });
    };
    expect((await decide('good')).allowed).toBe(true);
    for (const who of ['rogueleaf', 'two', 'evil', 'dnsonly', 'caleaf', 'fedleaf', 'nousage', 'certsign', undefined]) {
      const d = await decide(who);
      expect([who, d.allowed, d.reason, d.detail]).toEqual([who, false, 'untrusted issuer', DETAIL_NO_PEER]);
    }
    // A forwarded header naming the right workload does not stand in for a certificate.
    const spoof = {
      'X-Forwarded-Client-Cert': `URI=${PEER}`,
      'X-Spiffe-Id': PEER,
      'X-Client-Cert': PEER,
    };
    const d = await decide(undefined, spoof);
    expect([d.allowed, d.detail]).toEqual([false, DETAIL_NO_PEER]);
  });
});

describe('a reader that nothing uses', () => {
  test('a guard that checks no workspace refuses a call that names one, and its adapter does not start', async () => {
    const one = await agent();
    const g = guardWith(one.did, undefined);
    const resource = 'GET https://svc.example/charge';
    const credential = JSON.stringify(await one.a.sign(intent(resource)));
    for (const peerSpiffeId of [PEER, '']) {
      const d = await g.check(credential, { action: 'read', resource, peerSpiffeId });
      expect([d.allowed, d.reason, d.detail]).toEqual([false, 'untrusted issuer', DETAIL_NO_WORKSPACE_CHECK]);
    }
    const request = new Request('https://svc.example/charge', { headers: { 'Vouch-Credential': credential } });
    const peer = files.good ? new PeerSpiffe(trust) : new PeerSpiffe({ bundles: { 'example.org': chainsBundle() } });
    await expect(checkRequest(g, request, { action: 'read', resource, peerCertificate: { socket: undefined, peer } })).rejects.toThrow(
      /spiffe: new SpiffeBindings/,
    );
    expect((await g.check(credential, { action: 'read', resource })).allowed).toBe(true);
  });
});

function chainsBundle(): string[] {
  const file = path.join(__dirname, '..', '..', '..', 'test-vectors', 'spiffe', 'svid-chains.json');
  return JSON.parse(fs.readFileSync(file, 'utf8')).cases[0].bundle;
}

describe('files in place of values', () => {
  test('a file of bindings is read again at every check, and one that cannot be used counts for nothing', async () => {
    const [one, two] = [await agent(), await agent()];
    const made = [issueBinding(one.signer, PEER), issueBinding(two.signer, OTHER)];
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'bindings-'));
    const file = path.join(home, 'bindings.json');
    const said: string[] = [];
    const spy = vi.spyOn(console, 'error').mockImplementation((line: string) => void said.push(line));
    try {
      expect(() => new SpiffeBindings(file)).toThrow(/ENOENT/);
      fs.writeFileSync(file, '{');
      expect(() => new SpiffeBindings(file)).toThrow('it is not JSON');
      fs.writeFileSync(file, JSON.stringify(made.slice(0, 1)));
      const held = new SpiffeBindings(file);
      expect(held.refusal(one.did, PEER)).toBeUndefined();
      expect(held.refusal(two.did, OTHER)).toBe(DETAIL_NO_BINDING);
      fs.writeFileSync(file, JSON.stringify(made));
      expect(held.refusal(two.did, OTHER)).toBeUndefined();
      const forged = JSON.parse(JSON.stringify(made));
      forged[1].credentialSubject.spiffeId = PEER;
      for (const text of ['{', '"text"', '3', 'null', '['.repeat(100_000)]) {
        fs.writeFileSync(file, JSON.stringify(made[0])); // one alone is a file of bindings too
        expect(held.refusal(one.did, PEER)).toBeUndefined();
        fs.writeFileSync(file, text);
        said.length = 0;
        for (let i = 0; i < 3; i += 1) expect(held.refusal(one.did, PEER)).toBe(DETAIL_NO_BINDING);
        expect(said).toHaveLength(1);
      }
      // One that does not verify stops only itself, and the log names it, once.
      fs.writeFileSync(file, `\uFEFF${JSON.stringify([forged[1], 'junk', ...made])}`);
      said.length = 0;
      for (let i = 0; i < 3; i += 1) {
        expect(held.refusal(one.did, PEER)).toBeUndefined();
        expect(held.refusal(two.did, OTHER)).toBeUndefined();
        expect(held.refusal(two.did, PEER)).toBe(DETAIL_MISMATCH);
      }
      expect(said).toHaveLength(2);
      expect(said[0]).toContain(`binding_signature_invalid (number 1 in ${file}, by ${two.did})`);
      expect(said[1]).toContain('number 2');
      expect(() => new SpiffeBindings(file)).toThrow(/number 1 in/);
      // A pipe or a device in its place never keeps a call waiting.
      for (const swap of [() => execFileSync('mkfifo', [file]), () => fs.symlinkSync('/dev/zero', file), () => fs.mkdirSync(file)]) {
        fs.rmSync(file);
        swap();
        expect(held.refusal(one.did, PEER)).toBe(DETAIL_NO_BINDING);
        expect(() => new SpiffeBindings(file)).toThrow('it is not a file');
        fs.rmSync(file, { recursive: true });
        fs.writeFileSync(file, JSON.stringify(made[0]));
        expect(held.refusal(one.did, PEER)).toBeUndefined();
      }
      fs.rmSync(file);
      expect(held.refusal(one.did, PEER)).toBe(DETAIL_NO_BINDING);
      held.add(made[1]);
      expect(held.refusal(two.did, OTHER)).toBeUndefined();
    } finally {
      spy.mockRestore();
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  test('a binding with text that is not valid Unicode stops only itself', async () => {
    const [one, two] = [await agent(), await agent()];
    const good = issueBinding(one.signer, PEER);
    const fine = issueBinding(two.signer, OTHER);
    const bad = JSON.parse(JSON.stringify(fine));
    bad.proof.verificationMethod = `${bad.proof.verificationMethod}\ud800`;
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'bindings-'));
    const file = path.join(home, 'bindings.json');
    const said: string[] = [];
    const spy = vi.spyOn(console, 'error').mockImplementation((line: string) => void said.push(line));
    try {
      fs.writeFileSync(file, JSON.stringify([good]));
      const held = new SpiffeBindings(file);
      expect(held.refusal(one.did, PEER)).toBeUndefined();
      // The file is read again with the bad one in it: the good one goes on counting.
      fs.writeFileSync(file, JSON.stringify([bad, good]));
      said.length = 0;
      expect(held.refusal(one.did, PEER)).toBeUndefined();
      expect(held.refusal(two.did, OTHER)).toBe(DETAIL_NO_BINDING);
      expect(said.join()).toContain(`binding_malformed (number 1 in ${file}`);
      expect(() => new SpiffeBindings([bad])).toThrow('binding_malformed');
      // Sent with the call.
      const open = new SpiffeBindings([], { acceptPresented: true });
      expect(open.refusal(two.did, OTHER, { presented: bad })).toBe(DETAIL_BINDING_INVALID);
      expect(open.refusal(two.did, OTHER, { presented: fine })).toBeUndefined();
    } finally {
      spy.mockRestore();
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  test('an agent at a domain is bound with the key its calls are checked with', async () => {
    const site = async () => {
      const a = await AgentIdentity.create('agent.example', { persist: false, allowKeyExport: true });
      const privateKey = crypto.createPrivateKey({ key: JSON.parse(a.privateKeyJwk()), format: 'jwk' });
      const multikey = await a.signer.getPublicKeyMultikey();
      return { a, multikey, signer: { did: a.did, verificationMethod: `${a.did}#key-1`, privateKey } };
    };
    const [own, thief] = [await site(), await site()];
    const { did } = own.a;
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'bindings-'));
    const file = path.join(home, 'bindings.json');
    const write = (...bindings: unknown[]) => fs.writeFileSync(file, JSON.stringify(bindings));
    const [binding, forged] = [issueBinding(own.signer, PEER), issueBinding(thief.signer, OTHER)];
    write(binding);
    const guardOn = (key: string, options = {}) => {
      const policy = policyFromObject(
        {
          version: 1,
          target: TARGET,
          trust: { issuers: [did] },
          checks: { revocation: false },
          rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
        },
        { env: {} },
      );
      const method = { id: `${did}#key-1`, type: 'Multikey', controller: did, publicKeyMultibase: key };
      return new Guard(policy, {
        replayStore: new MemoryReplayStore(),
        spiffe: new SpiffeBindings(file, options),
        didFetch: async () => ({ id: did, verificationMethod: [method], assertionMethod: [method.id] }),
        log: false,
      });
    };
    const ask = async (guard: Guard, from: typeof own, peerSpiffeId: string, more = {}) =>
      guard.check(await from.a.sign(intent()), { action: 'read', resource: 'reports/q3', peerSpiffeId, ...more });
    try {
      const guard = guardOn(own.multikey);
      expect(await ask(guard, own, PEER)).toMatchObject({ allowed: true });
      expect(await ask(guard, own, OTHER)).toMatchObject({ allowed: false, detail: DETAIL_MISMATCH });
      // Somebody else's signature under its name gives nobody a way in.
      write(forged, binding);
      expect(await ask(guard, own, PEER)).toMatchObject({ allowed: true });
      expect(await ask(guard, own, OTHER)).toMatchObject({ allowed: false, detail: DETAIL_MISMATCH });
      write(forged);
      expect(await ask(guard, own, OTHER)).toMatchObject({ allowed: false, detail: DETAIL_BINDING_INVALID });
      // With a new key it is bound again.
      write(binding);
      expect(await ask(guardOn(thief.multikey), thief, PEER)).toMatchObject({ allowed: false, detail: DETAIL_BINDING_INVALID });
      // Sent with the call.
      write();
      const open = guardOn(own.multikey, { acceptPresented: true });
      expect(await ask(open, own, PEER, { spiffeBinding: binding })).toMatchObject({ allowed: true });
      expect(await ask(open, own, OTHER, { spiffeBinding: forged })).toMatchObject({ allowed: false });
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  test('a binding with the Ed25519 proof alone does not count for an agent that signs post-quantum', async () => {
    // Nothing is pinned and the policy asks for nothing: the key is in the agent's DID document.
    const did = 'did:web:agent.example';
    const keys = await generateIdentity('agent.example');
    const signer = new Signer({ mldsaKey: generateMLDSAKeyPair(), privateKey: keys.privateKeyJwk, did });
    const [ed25519, mldsa] = [await signer.getPublicKeyMultikey(), signer.publicKeyMLDSAMultikey()];
    const methods = [ed25519, mldsa].map((publicKeyMultibase, i) => ({
      id: `${did}#key-${i + 1}`, type: 'Multikey', controller: did, publicKeyMultibase,
    }));
    const document = { id: did, verificationMethod: methods, assertionMethod: methods.map((m) => m.id) };
    const privateKey = crypto.createPrivateKey({ key: JSON.parse(keys.privateKeyJwk), format: 'jwk' });
    const binding = issueBinding({ did, verificationMethod: `${did}#key-1`, privateKey }, PEER);
    const policy = policyFromObject(
      {
        version: 1,
        target: TARGET,
        trust: { issuers: [did] },
        checks: { revocation: false },
        rules: [{ did: '*', allow: [{ action: '*', target: '*', resource: '**' }] }],
      },
      { env: {} },
    );
    const ask = async (bindings: unknown[], spiffeBinding?: unknown) =>
      new Guard(policy, {
        replayStore: new MemoryReplayStore(),
        didFetch: async () => JSON.parse(JSON.stringify(document)),
        spiffe: new SpiffeBindings(bindings, { acceptPresented: true }),
        log: false,
      }).check(await signer.signPostQuantum(intent()), { action: 'read', resource: 'reports/q3', peerSpiffeId: PEER, spiffeBinding });
    expect(await ask([], binding)).toMatchObject({ allowed: false, detail: DETAIL_BINDING_INVALID });
    // Neither does one the server's owner loaded.
    expect(await ask([binding])).toMatchObject({ allowed: false, detail: DETAIL_BINDING_INVALID });
  });

  test('a changed file asks for no key until the agent calls, and a new key may arrive a little later', () => {
    const did = 'did:web:agent.example';
    const other = 'did:web:other.example';
    const pair = () => newEd25519KeyPair();
    const [first, second] = [pair(), pair()];
    const bind = (keys: typeof first, id: string, who = did) =>
      issueBinding({ did: who, verificationMethod: `${who}#key-1`, privateKey: keys.privateKey }, id);
    const said: string[] = [];
    const spy = vi.spyOn(console, 'error').mockImplementation((line: string) => void said.push(line));
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'bindings-'));
    const file = path.join(home, 'bindings.json');
    try {
      const asked: string[] = [];
      let answer = first.publicKey;
      const keyResolver = (who: string) => {
        asked.push(who);
        return answer;
      };
      fs.writeFileSync(file, JSON.stringify([bind(first, PEER)]));
      const held = new SpiffeBindings(file, { keyResolver });
      expect(held.refusal(did, PEER)).toBeUndefined();
      asked.length = 0;
      const more = Array.from({ length: 5 }, (_, i) => bind(second, `spiffe://example.org/${i}`));
      const all = [bind(second, PEER), ...more, bind(second, 'spiffe://example.org/other', other)];
      fs.writeFileSync(file, JSON.stringify(all));
      expect(held.refusal(did, PEER)).toBe(DETAIL_BINDING_INVALID);
      expect(asked).toEqual([did]);
      expect(said.join()).toContain('binding_signature_invalid');
      answer = second.publicKey;
      expect(held.refusal(did, PEER)).toBeUndefined();
      // A binding that comes with a call and names another agent looks up nobody.
      asked.length = 0;
      const sent = new SpiffeBindings([], { keyResolver, acceptPresented: true });
      expect(sent.refusal(did, PEER, { presented: bind(second, PEER, other) })).toBe(DETAIL_BINDING_INVALID);
      expect(asked).toEqual([]);
    } finally {
      spy.mockRestore();
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  test('a did:key agent and a lookup that fails: the same answer whenever it failed', async () => {
    const { did, signer } = await agent();
    const binding = issueBinding(signer, PEER);
    for (const atStart of [false, true]) {
      let down = atStart;
      const keyResolver = () => {
        if (down) throw new Error('timeout');
        return null;
      };
      const held = new SpiffeBindings([], { keyResolver });
      held.add(binding);
      down = false;
      expect(held.refusal(did, PEER)).toBeUndefined();
      down = true;
      expect(held.refusal(did, PEER)).toBeUndefined();
      const now = new Date(Date.now() + 6 * 60_000);
      expect(held.refusal(did, PEER, { now })).toBe(DETAIL_BINDING_INVALID);
    }
  });

  test('a waiting binding: what takes no key is checked first, a failed lookup is made again, the log says it once', async () => {
    const did = 'did:web:agent.example';
    const pair = () => newEd25519KeyPair();
    const [own, thief] = [pair(), pair()];
    const bind = (keys: typeof own, id: string, options = {}) =>
      issueBinding({ did, verificationMethod: `${did}#key-1`, privateKey: keys.privateKey }, id, options);
    const [binding, forged] = [bind(own, PEER), bind(thief, OTHER)];
    const long = JSON.parse(JSON.stringify(binding));
    long.validUntil = '2099-01-01T00:00:00Z';
    const elsewhere = bind(own, 'spiffe://example.com/billing');
    const trustDomains = ['example.org'];
    expect(() => new SpiffeBindings([long], { trustDomains })).toThrow('binding_lifetime_too_long');
    expect(() => new SpiffeBindings([elsewhere], { trustDomains })).toThrow('trust_domain_not_accepted');
    const said: string[] = [];
    const spy = vi.spyOn(console, 'error').mockImplementation((line: string) => void said.push(line));
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'bindings-'));
    const file = path.join(home, 'bindings.json');
    try {
      let down = true;
      let asked = 0;
      const keyResolver = () => {
        asked += 1;
        if (down) throw new Error('timeout');
        return own.publicKey;
      };
      fs.writeFileSync(file, '[]');
      const held = new SpiffeBindings(file, { keyResolver });
      fs.writeFileSync(file, JSON.stringify([binding, forged]));
      for (let i = 0; i < 3; i += 1) expect(held.refusal(did, PEER)).toBe(DETAIL_BINDING_INVALID);
      expect(said.filter((line) => line.includes('binding_key_unresolved'))).toHaveLength(2);
      down = false;
      expect(held.refusal(did, PEER)).toBeUndefined();
      const before = asked;
      expect(held.refusal(did, OTHER)).toBe(DETAIL_MISMATCH);
      expect(asked).toBe(before + 1); // the forged one alone: the other's answer is kept
      // For five minutes. Then it is asked again, and with no key the binding does not count.
      down = true;
      const minutes = (n: number) => new Date(Date.now() + n * 60_000);
      expect(held.refusal(did, PEER, { now: minutes(4) })).toBeUndefined();
      expect(held.refusal(did, PEER, { now: minutes(6) })).toBe(DETAIL_BINDING_INVALID);
      expect(held.refusal(did, PEER, { now: minutes(4) })).toBe(DETAIL_BINDING_INVALID);
      // One look-up for a call, however many bindings the agent has, and one line in the log for each reason.
      asked = 0;
      expect(held.refusal(did, PEER, { now: minutes(6) })).toBe(DETAIL_BINDING_INVALID);
      expect(asked).toBe(1);
      const reasons = said.filter((line) => line.includes(OTHER)).map((line) => /count: (\w+)/.exec(line)?.[1]);
      expect(reasons).toEqual(['binding_key_unresolved', 'binding_signature_invalid']);
      down = false;
      // Your own resolver is asked in place of the call's key.
      expect(() => new SpiffeBindings([bind(thief, PEER)], { keyResolver })).toThrow('binding_signature_invalid');
      const issuerKey = (await AgentIdentity.create(undefined, { persist: false })).did.slice('did:key:'.length);
      expect(new SpiffeBindings([binding], { keyResolver }).refusal(did, PEER, { issuerKey })).toBeUndefined();
      said.length = 0;
      const waits = new SpiffeBindings([forged]);
      for (let i = 0; i < 3; i += 1) expect(waits.refusal(did, OTHER, { issuerKey })).toBe(DETAIL_BINDING_INVALID);
      expect(said).toHaveLength(1);
      expect(said[0]).toContain(`binding_signature_invalid (${OTHER}, by ${did}). If the agent has a new key`);
    } finally {
      spy.mockRestore();
      fs.rmSync(home, { recursive: true, force: true });
    }
  });

  test('a bundle may be the path of a PEM file, with several authorities in it', () => {
    if (!files.good) return;
    const home = fs.mkdtempSync(path.join(os.tmpdir(), 'bundle-'));
    try {
      const file = path.join(home, 'workspaces-ca.pem');
      expect(() => new PeerSpiffe({ bundles: { 'example.org': file } })).toThrow(/cannot be read/);
      fs.writeFileSync(file, 'nothing');
      expect(() => new PeerSpiffe({ bundles: { 'example.org': file } })).toThrow(/no authority/);
      fs.writeFileSync(file, `${chainsBundle()[0]}
${ca}`);
      const leaf = new crypto.X509Certificate(files.good.cert).raw;
      for (const bundle of [file, String(ca)]) {
        expect(new PeerSpiffe({ bundles: { 'example.org': bundle } }).fromChain([leaf])).toBe(PEER);
      }
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  });
});

describe('the peer certificate without a TLS server', () => {
  test('a plain socket, a missing socket and an unverified TLS socket give no ID', async () => {
    const good = files.good;
    const raw = good ? new crypto.X509Certificate(good.cert).raw : Buffer.alloc(0);
    const fake = (over: Record<string, unknown>) => ({
      encrypted: true,
      authorized: true,
      getPeerCertificate: () => ({ raw }),
      ...over,
    });
    if (good) expect(peerSpiffeIdFromSocket(fake({}) as never, trust)).toBe(PEER);
    for (const socket of [
      undefined,
      null,
      {},
      fake({ encrypted: false }),
      fake({ authorized: false }),
      fake({ authorized: undefined }),
      fake({ authorized: 'true' }),
      fake({ getPeerCertificate: () => ({}) }),
      fake({ getPeerCertificate: () => null }),
    ]) {
      expect(() => peerSpiffeIdFromSocket(socket as never, trust)).toThrow(SpiffeError);
    }
    expect(() => peerSpiffeIdFromCertificate(new Uint8Array([1, 2, 3]), trust)).toThrow(SpiffeError);
    expect(() => peerSpiffeIdFromCertificate(new Uint8Array(0), trust)).toThrow(SpiffeError);
  });

  test('the adapter with no socket, or no opt-in, passes no peer', async () => {
    const one = await agent();
    const g = guardWith(one.did, new SpiffeBindings([issueBinding(one.signer, PEER)]));
    const request = async () =>
      new Request('https://svc.example/charge', {
        headers: {
          'Vouch-Credential': JSON.stringify(await one.a.sign(intent('GET https://svc.example/charge'))),
          'X-Spiffe-Id': PEER,
        },
      });
    const base = { action: 'read', resource: 'GET https://svc.example/charge' };
    const noSocket = await checkRequest(g, await request(), { ...base, peerCertificate: { socket: undefined, peer: new PeerSpiffe(trust) } });
    expect(noSocket.detail).toBe(DETAIL_NO_PEER);
    const noOptIn = await checkRequest(g, await request(), base);
    expect(noOptIn.detail).toBe(DETAIL_NO_PEER);
  });
});

// ---------------------------------------------------------------------------
// The shared chain vector: the same verdicts as Python and Go
// ---------------------------------------------------------------------------

describe('no TLS, or no client certificate: the reason Python and Go give', () => {
  const vector = JSON.parse(
    fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'spiffe', 'svid-chains.json'), 'utf8'),
  );
  const reader = () => new PeerSpiffe({ bundles: { 'example.org': vector.cases[0].bundle } });
  const reason = (socket: unknown) => {
    try {
      reader().fromSocket(socket as TlsSocketLike);
      return 'accepted';
    } catch (error) {
      return error instanceof SpiffeError ? error.reason : String(error);
    }
  };

  test('a missing socket, a plain socket and an empty chain are svid_unavailable', () => {
    expect(REASON_SVID_UNAVAILABLE).toBe('svid_unavailable');
    expect(reason(undefined)).toBe(REASON_SVID_UNAVAILABLE);
    expect(reason(null)).toBe(REASON_SVID_UNAVAILABLE);
    expect(reason({ encrypted: false, authorized: true, getPeerCertificate: () => ({}) })).toBe(REASON_SVID_UNAVAILABLE);
    expect(reason({ authorized: true })).toBe(REASON_SVID_UNAVAILABLE);
    expect(reason({ encrypted: true, authorized: true })).toBe(REASON_SVID_UNAVAILABLE);
    for (const authorized of [true, false]) {
      expect(reason({ encrypted: true, authorized, getPeerCertificate: () => ({}) })).toBe(REASON_SVID_UNAVAILABLE);
      expect(reason({ encrypted: true, authorized, getPeerCertificate: () => null })).toBe(REASON_SVID_UNAVAILABLE);
    }
  });

  test('a certificate the TLS layer did not verify is svid_untrusted', () => {
    const raw = new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x00]);
    expect(reason({ encrypted: true, authorized: false, getPeerCertificate: () => ({ raw }) })).toBe(REASON_SVID_UNTRUSTED);
  });
});

describe('the shared SVID chain vector', () => {
  const chains = JSON.parse(
    fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'spiffe', 'svid-chains.json'), 'utf8'),
  );
  const at = new Date(chains.now);
  const der = (text: string) => new Uint8Array(new crypto.X509Certificate(text).raw);

  test.each(chains.cases.map((c: { name: string }) => [c.name]))('%s', (name: string) => {
    const c = chains.cases.find((x: { name: string }) => x.name === name);
    let verdict: string;
    try {
      const reader = new PeerSpiffe({ bundles: { [chains.trustDomain]: c.bundle } });
      verdict = reader.fromChain(c.chain.map(der), at);
    } catch (error) {
      // A bundle certificate that is no CA cannot even build a reader: a refusal like the others.
      verdict = error instanceof SpiffeError ? error.reason : error instanceof TypeError ? 'svid_untrusted' : String(error);
    }
    expect(verdict).toBe(c.spiffeId ?? c.reason);
  });

  test('there are cases for name constraints, path length, critical extensions and key usage', () => {
    const names = chains.cases.map((c: { name: string }) => c.name).join(' ');
    for (const word of ['name_constraints', 'path_length', 'critical', 'key_cert_sign', 'basic_constraints', 'out_of_order', 'expired_extra', 'unread_kind']) {
      expect(names).toContain(word);
    }
  });
});

describe('a cross-signed intermediate does not hide a valid path', () => {
  function pem(cert: crypto.X509Certificate) {
    return cert.toString();
  }

  test('the chain is searched past an issuer that leads nowhere', () => {
    if (!openssl) return;
    // root -> inter; and a second certificate for the same intermediate key issued by an unknown CA.
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'spiffe-cross-'));
    const run = (...args: string[]) => execFileSync('openssl', args, { cwd: d, stdio: 'ignore' });
    try {
      run('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'root.key', '-out', 'root.pem', '-subj', '/CN=root', '-days', '2', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign');
      run('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'old.key', '-out', 'old.pem', '-subj', '/CN=old', '-days', '2', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign');
      run('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'inter.key', '-out', 'inter.csr', '-subj', '/CN=inter');
      fs.writeFileSync(path.join(d, 'ca.ext'), 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n');
      // The same intermediate key, certified twice: by an unknown CA and by the root.
      run('x509', '-req', '-in', 'inter.csr', '-CA', 'old.pem', '-CAkey', 'old.key', '-CAcreateserial', '-out', 'inter_old.pem', '-days', '2', '-extfile', 'ca.ext');
      run('x509', '-req', '-in', 'inter.csr', '-CA', 'root.pem', '-CAkey', 'root.key', '-CAcreateserial', '-out', 'inter_root.pem', '-days', '2', '-extfile', 'ca.ext');
      run('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=leaf');
      fs.writeFileSync(path.join(d, 'leaf.ext'), `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nsubjectAltName=URI:${PEER}\n`);
      run('x509', '-req', '-in', 'leaf.csr', '-CA', 'inter_root.pem', '-CAkey', 'inter.key', '-CAcreateserial', '-out', 'leaf.pem', '-days', '2', '-extfile', 'leaf.ext');
      const get = (f: string) => new crypto.X509Certificate(fs.readFileSync(path.join(d, f)));
      const root = get('root.pem');
      const reader = new PeerSpiffe({ bundles: { 'example.org': [pem(root)] } });
      const leaf = new Uint8Array(get('leaf.pem').raw);
      const viaOld = new Uint8Array(get('inter_old.pem').raw);
      const viaRoot = new Uint8Array(get('inter_root.pem').raw);
      // The certificate that leads nowhere comes first.
      expect(reader.fromChain([leaf, viaOld, viaRoot])).toBe(PEER);
      expect(reader.fromChain([leaf, viaRoot, viaOld])).toBe(PEER);
      expect(() => reader.fromChain([leaf, viaOld])).toThrowError(/svid_untrusted/);
    } finally {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------
// A chain built to be expensive, and name constraints written loosely
// ---------------------------------------------------------------------------

describe.skipIf(!openssl)('hostile chains', () => {
  let work = '';
  const sh = (...args: string[]) => execFileSync('openssl', args, { cwd: work, stdio: 'ignore' });
  const raw = (f: string) => new Uint8Array(new crypto.X509Certificate(fs.readFileSync(path.join(work, f))).raw);

  beforeAll(() => {
    work = fs.mkdtempSync(path.join(os.tmpdir(), 'spiffe-hostile-'));
    // The example.org bundle's CA, and an unrelated self-signed CA "I" that issues the leaf.
    for (const name of ['anchor', 'I']) {
      sh('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', `${name}.key`, '-out', `${name}.pem`, '-subj', `/CN=${name}`, '-days', '2', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign');
    }
    sh('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=leaf');
    fs.writeFileSync(path.join(work, 'leaf.ext'), `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nsubjectAltName=URI:${PEER}\n`);
    sh('x509', '-req', '-in', 'leaf.csr', '-CA', 'I.pem', '-CAkey', 'I.key', '-CAcreateserial', '-out', 'leaf.pem', '-days', '2', '-extfile', 'leaf.ext');
    // Eight re-issues of I: same subject, key and issuer, different bytes.
    for (let i = 1; i <= 8; i++) sh('x509', '-in', 'I.pem', '-signkey', 'I.key', '-set_serial', String(100 + i), '-days', '2', '-out', `I${i}.pem`);
  });
  afterAll(() => {
    if (work) fs.rmSync(work, { recursive: true, force: true });
  });

  const timed = (reader: PeerSpiffe, chain: Uint8Array[]) => {
    const start = Date.now();
    let reason = 'accepted';
    try {
      reader.fromChain(chain);
    } catch (error) {
      reason = error instanceof SpiffeError ? error.reason : String(error);
    }
    return { reason, ms: Date.now() - start };
  };

  test('copies of a self-signed CA cannot make the search explode', () => {
    const reader = new PeerSpiffe({ bundles: { 'example.org': [fs.readFileSync(path.join(work, 'anchor.pem'), 'utf8')] } });
    const leaf = raw('leaf.pem');
    const I = raw('I.pem');
    // Nine copies of the same certificate: collapsed to one, and never a long search.
    let result = timed(reader, [leaf, ...Array.from({ length: 8 }, () => I.slice())]);
    expect(result.reason).toBe('svid_untrusted');
    expect(result.ms).toBeLessThan(500);
    // Eight distinct re-issues with the same subject, key and issuer.
    result = timed(reader, [leaf, ...Array.from({ length: 8 }, (_, i) => raw(`I${i + 1}.pem`))]);
    expect(result.reason).toBe('svid_untrusted');
    expect(result.ms).toBeLessThan(500);
    // Forty copies: still one search, and quick.
    result = timed(reader, [leaf, ...Array.from({ length: 40 }, () => I.slice())]);
    expect(result.reason).toBe('svid_untrusted');
    expect(result.ms).toBeLessThan(500);
    // More than 64 certificates, the limit in every SDK, is refused outright.
    result = timed(reader, [leaf, ...Array.from({ length: 64 }, () => I.slice())]);
    expect(result.reason).toBe('svid_malformed');
    expect(result.ms).toBeLessThan(500);
  });

  // --- name constraints written loosely --------------------------------------

  /** A tiny DER tree, to rewrite one extension and leave the rest alone. */
  type Node = { tag: number; kids?: Node[]; value?: Uint8Array };
  const parse = (buf: Uint8Array, start = 0, end = buf.length): Node[] => {
    const out: Node[] = [];
    let at = start;
    while (at < end) {
      const tag = buf[at];
      let len = buf[at + 1];
      let hdr = 2;
      if (len & 0x80) {
        const n = len & 0x7f;
        len = 0;
        for (let i = 0; i < n; i++) len = len * 256 + buf[at + 2 + i];
        hdr = 2 + n;
      }
      const body = buf.subarray(at + hdr, at + hdr + len);
      const constructed = (tag & 0x20) !== 0 && tag !== 0x04;
      out.push(constructed ? { tag, kids: parse(buf, at + hdr, at + hdr + len) } : { tag, value: body });
      at += hdr + len;
    }
    return out;
  };
  const enc = (n: Node): Buffer => {
    const body = n.kids ? Buffer.concat(n.kids.map(enc)) : Buffer.from(n.value ?? []);
    const len = body.length < 128 ? Buffer.from([body.length]) : body.length < 256 ? Buffer.from([0x81, body.length]) : Buffer.from([0x82, body.length >> 8, body.length & 0xff]);
    return Buffer.concat([Buffer.from([n.tag]), len, body]);
  };
  const NC_OID = Buffer.from([0x55, 0x1d, 0x1e]);
  /** The intermediate certificate with its NameConstraints value replaced. */
  const withNameConstraints = (der: Uint8Array, body: Node): Uint8Array => {
    const [cert] = parse(der);
    const tbs = cert.kids![0];
    const exts = tbs.kids!.find((k) => k.tag === 0xa3)!.kids![0];
    const ext = exts.kids!.find((e) => Buffer.from(e.kids![0].value!).equals(NC_OID))!;
    ext.kids![ext.kids!.length - 1] = { tag: 0x04, value: enc(body) };
    return new Uint8Array(enc(cert));
  };
  const uri = (text: string): Node => ({ tag: 0x86, value: Buffer.from(text) });
  const tree = (base: Node, ...more: Node[]): Node => ({ tag: 0x30, kids: [base, ...more] });

  test('name constraints are read strictly', () => {
    sh('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'inter.key', '-out', 'inter.csr', '-subj', '/CN=inter');
    fs.writeFileSync(path.join(work, 'inter.ext'), 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nnameConstraints=critical,permitted;URI:example.org\n');
    sh('x509', '-req', '-in', 'inter.csr', '-CA', 'anchor.pem', '-CAkey', 'anchor.key', '-CAcreateserial', '-out', 'inter.pem', '-days', '2', '-extfile', 'inter.ext');
    fs.writeFileSync(path.join(work, 'nc.ext'), `basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nsubjectAltName=URI:${PEER}\n`);
    sh('x509', '-req', '-in', 'leaf.csr', '-CA', 'inter.pem', '-CAkey', 'inter.key', '-CAcreateserial', '-out', 'ncleaf.pem', '-days', '2', '-extfile', 'nc.ext');
    const reader = new PeerSpiffe({ bundles: { 'example.org': [fs.readFileSync(path.join(work, 'anchor.pem'), 'utf8')] } });
    const leaf = raw('ncleaf.pem');
    const inter = raw('inter.pem');
    expect(reader.fromChain([leaf, inter])).toBe(PEER);
    const permitted = (...trees: Node[]): Node => ({ tag: 0x30, kids: [{ tag: 0xa0, kids: trees }] });
    const cases: Record<string, Node> = {
      'an empty permitted list': permitted(),
      'an unknown tag in the extension': { tag: 0x30, kids: [{ tag: 0xa0, kids: [tree(uri('example.org'))] }, { tag: 0xa2, kids: [] }] },
      'the permitted list twice': { tag: 0x30, kids: [{ tag: 0xa0, kids: [tree(uri('example.org'))] }, { tag: 0xa0, kids: [tree(uri('example.org'))] }] },
      'a minimum above zero': permitted(tree(uri('example.org'), { tag: 0x80, value: Buffer.from([1]) })),
      'a maximum': permitted(tree(uri('example.org'), { tag: 0x81, value: Buffer.from([0]) })),
    };
    for (const [name, body] of Object.entries(cases)) {
      let reason = 'accepted';
      try {
        reader.fromChain([leaf, withNameConstraints(inter, body)]);
      } catch (error) {
        reason = error instanceof SpiffeError ? error.reason : String(error);
      }
      expect(reason, name).toBe('svid_malformed');
    }
    // A critical constraint on a kind of name nobody knows refuses the chain, as in every SDK.
    const unknown = permitted(tree({ tag: 0x89, value: Buffer.from('example.org') }));
    expect(() => reader.fromChain([leaf, withNameConstraints(inter, unknown)])).toThrowError(/svid_untrusted/);
    // A minimum of zero written out is not DER, which leaves a default value out.
    const zero = permitted(tree(uri('example.org'), { tag: 0x80, value: Buffer.from([0]) }));
    expect(() => reader.fromChain([leaf, withNameConstraints(inter, zero)])).toThrowError(/svid_malformed/);
  });

  test('a BOOLEAN must be exactly one byte long', () => {
    // Uses the certificates the test above made.
    const reader = new PeerSpiffe({ bundles: { 'example.org': [fs.readFileSync(path.join(work, 'anchor.pem'), 'utf8')] } });
    const leaf = raw('ncleaf.pem');
    const inter = raw('inter.pem');
    /** The certificate with one extension rewritten by `edit`. */
    const rewrite = (der: Uint8Array, oid: number[], edit: (ext: Node) => void): Uint8Array => {
      const [cert] = parse(der);
      const exts = cert.kids![0].kids!.find((k) => k.tag === 0xa3)!.kids![0];
      edit(exts.kids!.find((e) => Buffer.from(e.kids![0].value!).equals(Buffer.from(oid)))!);
      return new Uint8Array(enc(cert));
    };
    const reason = (chain: Uint8Array[]) => {
      try {
        return reader.fromChain(chain);
      } catch (error) {
        return error instanceof SpiffeError ? error.reason : String(error);
      }
    };
    for (const value of [Buffer.alloc(0), Buffer.from([0xff, 0xff])]) {
      // The critical flag of the leaf's KeyUsage.
      const badLeaf = rewrite(leaf, [0x55, 0x1d, 0x0f], (ext) => {
        ext.kids![1] = { tag: 0x01, value };
      });
      expect(reason([badLeaf, inter]), `critical flag of ${value.length} bytes`).toBe('svid_malformed');
      // The CA flag in the intermediate's BasicConstraints.
      const badInter = rewrite(inter, [0x55, 0x1d, 0x13], (ext) => {
        ext.kids![ext.kids!.length - 1] = { tag: 0x04, value: enc({ tag: 0x30, kids: [{ tag: 0x01, value }] }) };
      });
      expect(reason([leaf, badInter]), `CA flag of ${value.length} bytes`).toBe('svid_malformed');
    }
  });
});

describe('the shared certificate vectors', () => {
  const der = (text: string) => new Uint8Array(Buffer.from(text.replace(/-----[^-]+-----|\s/g, ''), 'base64'));

  const play = (file: string) => {
    const vector = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'test-vectors', 'spiffe', file), 'utf8'));
    for (const one of vector.cases) {
      // A reader of its own: it remembers the intermediates it has seen.
      const reader = new PeerSpiffe({ bundles: vector.bundles });
      let got: Record<string, unknown>;
      try {
        got = { spiffeId: reader.fromChain(one.chain.map(der), new Date(vector.now)) };
      } catch (error) {
        const refusal = error as SpiffeError;
        got = { spiffeId: null, reason: refusal.reason, ...(refusal.detail === undefined ? {} : { detail: refusal.detail }) };
      }
      const want = one.spiffeId ? { spiffeId: one.spiffeId } : { spiffeId: null, reason: one.reason, ...(one.detail ? { detail: one.detail } : {}) };
      expect(got, one.name).toEqual(want);
    }
  };

  test('the peer certificate vectors', () => play('peer-certificates.json'));
  test('the workload certificate vectors', () => play('svid-certificates.json'));
});
