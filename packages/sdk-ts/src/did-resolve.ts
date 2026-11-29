/**
 * Issuer key resolution for the verifier: did:key and did:web.
 *
 * did:key is self-certifying: the key is the multikey after the prefix, so it
 * resolves offline. It must be an Ed25519 public-key codec at its exact length,
 * canonical and not of small order (see ./multikey and ./ed25519-strict).
 *
 * did:web is resolved through the DID document at the URL the DID names, and a
 * key from it is used only when all of this holds:
 *
 * - the document's `id` is the DID;
 * - the method is the one the proof names (never "the first key");
 * - the method's `controller` is the DID;
 * - the method is listed in `assertionMethod`, by reference (absolute or
 *   relative id) or embedded there;
 * - no two methods in the document share an id;
 * - the key is the algorithm the proof needs (Ed25519 or ML-DSA-44). A JWK key
 *   is used only when its `use`, if present, is "sig" and its `key_ops`, if
 *   present, include "verify", and never when it carries private material.
 */

import * as crypto from 'crypto';

import { ed25519PublicKeyFromRaw } from './data-integrity';
import { decode as decodeMultikey } from './multikey';
import { safeFetchJson, type JsonFetcher } from './safe-fetch';

type Obj = Record<string, unknown>;

function asObj(v: unknown): Obj | null {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Obj) : null;
}

/** A DID could not be resolved to a usable key. Messages are fixed text. */
export class DidResolutionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DidResolutionError';
  }
}

// ---------------------------------------------------------------------------
// did:key
// ---------------------------------------------------------------------------

/** The Ed25519 public key a did:key names, or throw. */
export function ed25519KeyFromDidKey(did: string): crypto.KeyObject {
  if (typeof did !== 'string' || !did.startsWith('did:key:')) {
    throw new DidResolutionError('not a did:key');
  }
  const body = did.slice('did:key:'.length);
  if (body.includes('#') || body.includes('?') || body.includes('/')) {
    throw new DidResolutionError('a did:key has no path, query or fragment');
  }
  const { algorithm, rawKey } = decodeMultikey(body);
  if (algorithm !== 'Ed25519') throw new DidResolutionError('the did:key is not an Ed25519 key');
  return ed25519PublicKeyFromRaw(rawKey);
}

// ---------------------------------------------------------------------------
// did:web -> URL
// ---------------------------------------------------------------------------

const LABEL = /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$/;
const PORT = /^[1-9][0-9]{0,4}$/;
const HOST_AND_PORT = /^([^%]*)%3[Aa]([^%]*)$/;
const SEGMENT = /^[A-Za-z0-9._~!$&'()*+,;=@%-]+$/;
const PERCENT = /%([0-9A-Fa-f]{2})/g;

/** True for a host any IPv4 parser would read as an address (127.1, 0x7f000001, ...). */
function looksLikeIpv4(host: string): boolean {
  const labels = host.split('.');
  return labels.length <= 4 && labels.every((l) => /^(?:0[xX][0-9A-Fa-f]*|[0-9]+)$/.test(l));
}

/** What a path segment may not hold once decoded. */
function forbiddenInSegment(ch: string): boolean {
  const c = ch.charCodeAt(0);
  return '/\\?#%'.includes(ch) || c <= 0x20 || c === 0x7f;
}

/**
 * Split a did:web into host, port and path segments, strictly (Python's
 * `vouch.did_web.parse_did_web`):
 *
 * - the host is one or more LDH labels (letters, digits and hyphens, 1 to 63
 *   characters, no leading or trailing hyphen; punycode is LDH), at most 253
 *   characters, and not an IP address in any form;
 * - the only percent-encoding in the host part is `%3A` before a port of 1 to
 *   65535;
 * - every path segment is non-empty, is not `.` or `..`, and holds no `/`,
 *   `?`, `#`, `\`, `%` or whitespace, raw or percent-encoded.
 *
 * @throws DidResolutionError the DID breaks one of the rules.
 */
export function parseDidWeb(did: string): { host: string; port: number | null; segments: string[] } {
  if (typeof did !== 'string' || !did.startsWith('did:web:') || did.length > 2048) {
    throw new DidResolutionError('not a did:web identifier');
  }
  const parts = did.slice('did:web:'.length).split(':');
  let hostPart = parts[0];
  const segments = parts.slice(1);
  let port: number | null = null;
  if (hostPart.includes('%')) {
    const m = HOST_AND_PORT.exec(hostPart);
    if (!m) throw new DidResolutionError('a did:web host may only percent-encode the colon before a port');
    if (!PORT.test(m[2]) || Number(m[2]) > 65535) throw new DidResolutionError('a did:web port must be 1 to 65535');
    hostPart = m[1];
    port = Number(m[2]);
  }
  const host = hostPart;
  if (!host || host.length > 253) throw new DidResolutionError('a did:web host must be 1 to 253 characters');
  const labels = host.split('.');
  if (!labels.every((l) => LABEL.test(l))) {
    throw new DidResolutionError('a did:web host must be letters, digits, hyphens and dots');
  }
  if (/^[0-9]+$/.test(labels[labels.length - 1]) || looksLikeIpv4(host)) {
    throw new DidResolutionError('a did:web host must be a domain name, not an IP address');
  }
  for (const seg of segments) {
    if (!seg || !SEGMENT.test(seg)) {
      throw new DidResolutionError('a did:web path segment is empty or holds a forbidden character');
    }
    if (seg.replace(PERCENT, '').includes('%')) {
      throw new DidResolutionError('a did:web path segment holds a broken percent-escape');
    }
    const decoded = seg.replace(PERCENT, (_, h: string) => String.fromCharCode(parseInt(h, 16)));
    if (decoded === '.' || decoded === '..' || [...decoded].some(forbiddenInSegment)) {
      throw new DidResolutionError('a did:web path segment holds a forbidden character');
    }
  }
  return { host, port, segments };
}

/**
 * The https URL of a did:web's DID document, after {@link parseDidWeb}:
 * `did:web:example.com` is `https://example.com/.well-known/did.json`,
 * `did:web:example.com:user:alice` is `https://example.com/user/alice/did.json`
 * and `did:web:example.com%3A8080` is `https://example.com:8080/.well-known/did.json`.
 */
export function didWebToUrl(did: string): string {
  const { host, port, segments } = parseDidWeb(did);
  const authority = port === null ? host : `${host}:${port}`;
  const path = segments.length ? '/' + segments.join('/') + '/did.json' : '/.well-known/did.json';
  return `https://${authority}${path}`;
}

/**
 * Fetch and check a did:web DID document: it must be a JSON object whose `id`
 * is the DID.
 */
export async function resolveDidWebDocument(did: string, fetchJson?: JsonFetcher): Promise<Obj> {
  const url = didWebToUrl(did);
  let doc: unknown;
  try {
    doc = await (fetchJson ?? ((u: string) => safeFetchJson(u, { strict: true })))(url);
  } catch {
    throw new DidResolutionError('the DID document could not be fetched');
  }
  const o = asObj(doc);
  if (!o) throw new DidResolutionError('the DID document is not a JSON object');
  if (o.id !== did) throw new DidResolutionError("the DID document's id is not the DID");
  return o;
}

// ---------------------------------------------------------------------------
// Picking the key a proof names out of a DID document
// ---------------------------------------------------------------------------

function list(doc: Obj, key: string): unknown[] {
  const v = doc[key];
  if (v === undefined || v === null) return [];
  return Array.isArray(v) ? v : [v];
}

function absoluteId(ref: unknown, did: string): string | null {
  if (typeof ref !== 'string' || ref.length === 0) return null;
  return ref.startsWith('#') ? did + ref : ref;
}

/**
 * Every verification method in the document by absolute id: the
 * `verificationMethod` list and the methods embedded in `assertionMethod`.
 *
 * @throws DidResolutionError two methods share an id.
 */
export function documentMethods(doc: Obj, did: string): Map<string, Obj> {
  const found = new Map<string, Obj>();
  for (const vm of [...list(doc, 'verificationMethod'), ...list(doc, 'assertionMethod')]) {
    const o = asObj(vm);
    if (!o) continue;
    const id = absoluteId(o.id, did);
    if (!id) continue;
    if (found.has(id)) throw new DidResolutionError('the DID document lists one method id twice');
    found.set(id, o);
  }
  return found;
}

function assertionIds(doc: Obj, did: string): Set<string> {
  const ids = new Set<string>();
  for (const ref of list(doc, 'assertionMethod')) {
    const id = absoluteId(asObj(ref) ? (ref as Obj).id : ref, did);
    if (id) ids.add(id);
  }
  return ids;
}

const B64URL = /^[A-Za-z0-9_-]+$/;

function strictB64url(v: unknown): Uint8Array | null {
  if (typeof v !== 'string' || !B64URL.test(v) || v.length % 4 === 1) return null;
  const out = Buffer.from(v, 'base64url');
  return out.toString('base64url') === v ? new Uint8Array(out) : null;
}

function jwkUsableForVerify(jwk: Obj): boolean {
  if ('d' in jwk || 'priv' in jwk) return false;
  if (jwk.use !== undefined && jwk.use !== 'sig') return false;
  if (jwk.key_ops !== undefined) {
    if (!Array.isArray(jwk.key_ops) || !jwk.key_ops.includes('verify')) return false;
  }
  return true;
}

export type KeyAlgorithm = 'Ed25519' | 'ML-DSA-44';

/** The method a proof names, if it is an assertionMethod key of the DID. */
function assertionMethodFor(doc: Obj, did: string, vmRef: unknown): Obj {
  const id = absoluteId(vmRef, did);
  if (!id || id.split('#')[0] !== did) {
    throw new DidResolutionError("the proof's verificationMethod is not one of the issuer's");
  }
  const vm = documentMethods(doc, did).get(id);
  if (!vm) throw new DidResolutionError('the verificationMethod is not in the DID document');
  if (vm.controller !== did) throw new DidResolutionError('the verificationMethod is not controlled by the DID');
  if (!assertionIds(doc, did).has(id)) {
    throw new DidResolutionError('the verificationMethod is not listed in assertionMethod');
  }
  return vm;
}

function rawKeyOf(vm: Obj, algorithm: KeyAlgorithm): Uint8Array | null {
  const multibase = vm.publicKeyMultibase;
  const jwk = asObj(vm.publicKeyJwk);
  if (multibase !== undefined && jwk) return null; // two keys in one method: ambiguous
  if (typeof multibase === 'string') {
    try {
      const { algorithm: alg, rawKey } = decodeMultikey(multibase);
      return alg === algorithm ? rawKey : null;
    } catch {
      return null;
    }
  }
  if (jwk && jwkUsableForVerify(jwk)) {
    if (algorithm === 'Ed25519' && jwk.kty === 'OKP' && jwk.crv === 'Ed25519') {
      const x = strictB64url(jwk.x);
      return x && x.length === 32 ? x : null;
    }
    if (algorithm === 'ML-DSA-44' && jwk.kty === 'AKP' && jwk.alg === 'ML-DSA-44') {
      const pub = strictB64url(jwk.pub);
      return pub && pub.length === 1312 ? pub : null;
    }
  }
  return null;
}

/**
 * The Ed25519 key that `vmRef` names in `doc`, under the rules in the module
 * docs.
 *
 * @throws DidResolutionError the method is missing, not the DID's, not an
 *   assertion key, or not a usable Ed25519 key.
 */
export function ed25519KeyFromDocument(doc: Obj, did: string, vmRef: unknown): crypto.KeyObject {
  if (doc.id !== did) throw new DidResolutionError("the DID document's id is not the DID");
  const raw = rawKeyOf(assertionMethodFor(doc, did, vmRef), 'Ed25519');
  if (!raw) throw new DidResolutionError('the verificationMethod is not a usable Ed25519 key');
  try {
    return ed25519PublicKeyFromRaw(raw);
  } catch {
    throw new DidResolutionError('the verificationMethod is not a usable Ed25519 key');
  }
}

/** The ML-DSA-44 key (1312 raw bytes) that `vmRef` names in `doc`. */
export function mldsa44KeyFromDocument(doc: Obj, did: string, vmRef: unknown): Uint8Array {
  if (doc.id !== did) throw new DidResolutionError("the DID document's id is not the DID");
  const raw = rawKeyOf(assertionMethodFor(doc, did, vmRef), 'ML-DSA-44');
  if (!raw) throw new DidResolutionError('the verificationMethod is not a usable ML-DSA-44 key');
  return raw;
}

/**
 * True when the document publishes a well-formed ML-DSA-44 key that the DID
 * controls and lists in assertionMethod. A verifier then requires a
 * post-quantum proof set from this issuer, so a stripped set cannot pass as a
 * classical credential.
 */
export function publishesMlDsa44Key(doc: Obj, did: string): boolean {
  let methods: Map<string, Obj>;
  try {
    methods = documentMethods(doc, did);
  } catch {
    return false;
  }
  const assertion = assertionIds(doc, did);
  for (const [id, vm] of methods) {
    if (vm.controller === did && assertion.has(id) && rawKeyOf(vm, 'ML-DSA-44')) return true;
  }
  return false;
}
