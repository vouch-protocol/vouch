/**
 * Builds did:webvh logs the way a controller does (spec 3.6.1, 3.6.3), for the
 * did:webvh tests. A port of the builder in test-vectors/did-webvh/generate.py:
 * the same fixed seeds (Ed25519 seed n is the number n as 32 big-endian
 * bytes), the same times and the same documents, with hooks that break one
 * step on purpose.
 */
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

import { hashData } from '../src/data-integrity';
import { canonicalize } from '../src/jcs';
import { b58encode, encodeEd25519Public, encodeMLDSA44Public } from '../src/multikey';

type Obj = Record<string, unknown>;

export const NOW = '2026-11-30T00:00:00Z';
const T0_MS = Date.UTC(2026, 0, 1);
export const ASSERTION_SEED = 100;
export const CONTEXT = ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/multikey/v1'];
export const TEMPLATE = 'did:webvh:{SCID}:example.com';
/** The did:webvh test suite's parser SCID. */
export const S = 'QmUy89VrfryQ254CeHZzQfmcKqByPoKNGqYykP3SeXuegQ';

const ROOT = path.join(__dirname, '..', '..', '..');
export const SUITE = path.join(ROOT, 'test-vectors', 'did-webvh', 'suite');

/** A versionTime: T0 plus the given days and seconds, whole seconds, Z. */
export function at(days = 0, seconds = 0): string {
  const ms = T0_MS + days * 86_400_000 + seconds * 1000;
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

function seedBytes(seed: number): Buffer {
  const out = Buffer.alloc(32);
  out.writeUInt32BE(seed, 28);
  return out;
}

const PKCS8_ED25519 = Buffer.from('302e020100300506032b657004220420', 'hex');

/** The Ed25519 key whose 32-byte seed is the big-endian number `seed`. */
export function privateKey(seed: number): crypto.KeyObject {
  return crypto.createPrivateKey({ key: Buffer.concat([PKCS8_ED25519, seedBytes(seed)]), format: 'der', type: 'pkcs8' });
}

export function rawPublic(seed: number): Uint8Array {
  const jwk = crypto.createPublicKey(privateKey(seed)).export({ format: 'jwk' }) as { x: string };
  return new Uint8Array(Buffer.from(jwk.x, 'base64url'));
}

/** The Multikey of seed `seed`'s public key. */
export function mk(seed: number): string {
  return encodeEd25519Public(rawPublic(seed));
}

/** A private Ed25519 JWK for a Signer. */
export function privateJwk(seed: number): string {
  return JSON.stringify({
    kty: 'OKP',
    crv: 'Ed25519',
    x: Buffer.from(rawPublic(seed)).toString('base64url'),
    d: seedBytes(seed).toString('base64url'),
  });
}

/** The public Ed25519 JWK of seed `seed`. */
export function publicJwk(seed: number): string {
  return JSON.stringify({ kty: 'OKP', crv: 'Ed25519', x: Buffer.from(rawPublic(seed)).toString('base64url') });
}

export function didKeyVm(seed: number): string {
  return `did:key:${mk(seed)}#${mk(seed)}`;
}

function sha256Multihash(data: Uint8Array): string {
  const digest = crypto.createHash('sha256').update(data).digest();
  return b58encode(Uint8Array.from([0x12, 0x20, ...digest]));
}

/** The pre-rotation hash of seed `seed`'s Multikey (spec 3.7.6). */
export function keyHash(seed: number): string {
  return sha256Multihash(new TextEncoder().encode(mk(seed)));
}

export function multihash(value: unknown): string {
  return sha256Multihash(canonicalize(value));
}

/** The ML-DSA-44 public key of the hybrid-eddsa-mldsa44 vector. */
export function mldsa44Multikey(): string {
  const vector = JSON.parse(
    fs.readFileSync(path.join(ROOT, 'test-vectors', 'hybrid-eddsa-mldsa44', 'vector.json'), 'utf8')
  );
  return encodeMLDSA44Public(new Uint8Array(Buffer.from(vector.mldsa44.public_key_b64, 'base64')));
}

/** A DID document that lists the assertion key (seed 100) for credentials. */
export function documentFor(did: string, opts: { mldsa?: boolean; extra?: Obj } = {}): Obj {
  const methods: Obj[] = [
    { id: did + '#key-1', type: 'Multikey', controller: did, publicKeyMultibase: mk(ASSERTION_SEED) },
  ];
  const assertion = [did + '#key-1'];
  if (opts.mldsa) {
    methods.push({ id: did + '#key-pq', type: 'Multikey', controller: did, publicKeyMultibase: mldsa44Multikey() });
    assertion.push(did + '#key-pq');
  }
  return {
    '@context': [...CONTEXT],
    id: did,
    verificationMethod: methods,
    authentication: [did + '#key-1'],
    assertionMethod: assertion,
    ...(opts.extra ?? {}),
  };
}

/** First-entry parameters: method, scid placeholder and updateKeys. */
export function genesis(updateKeys: number[], params: Obj = {}): Obj {
  return { method: 'did:webvh:1.0', scid: '{SCID}', updateKeys: updateKeys.map(mk), ...params };
}

export interface ProofOptions {
  /** Defaults to the entry's versionTime; null leaves it out. */
  created?: string | null;
  vm?: string;
  signWith?: number;
  /** Replace or add proof members (null removes one). */
  fields?: Obj;
}

/** An eddsa-jcs-2022 proof on `entry` (without its proof) by seed `seed`. */
export function makeProof(entry: Obj, seed: number, opts: ProofOptions = {}): Obj {
  const proof: Obj = {
    type: 'DataIntegrityProof',
    cryptosuite: 'eddsa-jcs-2022',
    verificationMethod: opts.vm ?? didKeyVm(seed),
    created: opts.created ?? entry.versionTime,
    proofPurpose: 'assertionMethod',
  };
  if (opts.created === null) delete proof.created;
  for (const [name, value] of Object.entries(opts.fields ?? {})) {
    if (value === null) delete proof[name];
    else proof[name] = value;
  }
  const body: Obj = { ...entry };
  delete body.proof;
  // hashData refuses a proof @context that is not the document's, so a proof
  // built to carry one anyway is signed without it (the log is refused for
  // the member before any signature is checked).
  const signed: Obj = { ...proof };
  if ('@context' in signed && signed['@context'] !== body['@context']) delete signed['@context'];
  const signature = crypto.sign(null, hashData(body, signed), privateKey(opts.signWith ?? seed));
  proof.proofValue = 'z' + b58encode(new Uint8Array(signature));
  return proof;
}

type Hook = (entry: Obj) => void;

export interface StepOptions {
  mldsa?: boolean;
  beforeHash?: Hook;
  beforeSign?: Hook;
  afterSign?: Hook;
  predecessor?: string;
  number?: number;
  proofs?: (entry: Obj) => Obj[];
}

function clone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value));
}

/** Builds a did:webvh log, one step at a time. */
export class Log {
  entries: Obj[] = [];
  scid = '';
  did = '';

  constructor(readonly domain = 'example.com') {}

  create(signers: number[], time: string, params: Obj, state?: Obj, opts: StepOptions = {}): this {
    const template = `did:webvh:{SCID}:${this.domain}`;
    const prelim = {
      versionId: '{SCID}',
      versionTime: time,
      parameters: params,
      state: state ?? documentFor(template, { mldsa: opts.mldsa }),
    };
    const scid = multihash(prelim);
    // The placeholder is replaced as text, everywhere (spec 3.6.1 step 5.2).
    const entry = JSON.parse(JSON.stringify(prelim).split('{SCID}').join(scid)) as Obj;
    this.scid = scid;
    this.did = `did:webvh:${scid}:${this.domain}`;
    opts.beforeHash?.(entry);
    entry.versionId = opts.predecessor ?? scid;
    entry.versionId = `${opts.number ?? 1}-${multihash(entry)}`;
    return this.finish(entry, signers, opts);
  }

  update(signers: number[], time: string, params: Obj, state?: Obj, opts: StepOptions = {}): this {
    const previous = this.entries[this.entries.length - 1];
    const entry: Obj = {
      versionId: opts.predecessor ?? previous.versionId,
      versionTime: time,
      parameters: params,
      state: state ?? clone(previous.state),
    };
    opts.beforeHash?.(entry);
    const n = opts.number ?? this.entries.length + 1;
    entry.versionId = `${n}-${multihash(entry)}`;
    return this.finish(entry, signers, opts);
  }

  private finish(entry: Obj, signers: number[], opts: StepOptions): this {
    opts.beforeSign?.(entry);
    entry.proof = opts.proofs ? opts.proofs(entry) : signers.map((s) => makeProof(entry, s));
    opts.afterSign?.(entry);
    this.entries.push(entry);
    return this;
  }

  lines(): string[] {
    return this.entries.map((e) => JSON.stringify(e));
  }

  text(): string {
    return this.lines()
      .map((line) => line + '\n')
      .join('');
  }

  bytes(): Uint8Array {
    return new TextEncoder().encode(this.text());
  }

  truncated(count: number): Uint8Array {
    return serialize(this.entries.slice(0, count));
  }

  copy(): Log {
    const out = new Log(this.domain);
    out.entries = clone(this.entries);
    out.scid = this.scid;
    out.did = this.did;
    return out;
  }
}

export function serialize(entries: Obj[]): Uint8Array {
  return new TextEncoder().encode(entries.map((e) => JSON.stringify(e) + '\n').join(''));
}

/** One entry, update key seed 1. */
export function basic(domain = 'example.com', params: Obj = {}, opts: StepOptions = {}): Log {
  return new Log(domain).create([1], at(0), genesis([1], params), undefined, opts);
}

/** Three entries by update key seed 1; the second adds a service. */
export function multi(): Log {
  const log = basic();
  const state = clone(log.entries[0].state) as Obj;
  state.service = [{ id: log.did + '#site', type: 'LinkedDomains', serviceEndpoint: 'https://example.com/' }];
  log.update([1], at(1), {}, state);
  log.update([1], at(2), {});
  return log;
}

/** Pre-rotation: each entry commits to the next entry's key. */
export function preRotated(): Log {
  const log = new Log().create([1], at(0), genesis([1], { nextKeyHashes: [keyHash(2)] }));
  log.update([2], at(1), { updateKeys: [mk(2)], nextKeyHashes: [keyHash(3)] });
  log.update([3], at(2), { updateKeys: [mk(3)], nextKeyHashes: [keyHash(4)] });
  return log;
}

export function deactivated(): Log {
  const log = basic();
  log.update([1], at(1), { updateKeys: [], deactivated: true });
  return log;
}

export function suite(name: string): Uint8Array {
  return new Uint8Array(fs.readFileSync(path.join(SUITE, name.replace('/', '--') + '.jsonl')));
}

export function suiteEntries(name: string): Obj[] {
  return new TextDecoder()
    .decode(suite(name))
    .split('\n')
    .filter((line) => line)
    .map((line) => JSON.parse(line));
}
