/**
 * Issuer key resolution for the verifier: did:key and did:web.
 *
 * did:key is self-certifying: the key is the multikey after the prefix, so it
 * resolves offline. It must be an Ed25519 public-key codec at its exact length,
 * canonical and not of small order (see ./multikey and ./ed25519-strict).
 *
 * did:web is resolved through the DID document at the URL the DID names (a
 * did:webvh state goes through the same rules), and a key from it is used only
 * when all of this holds (`assertionKey`, the port of Python's
 * `DIDDocument.assertion_key`):
 *
 * - the document's `id` is the DID;
 * - the method is the one the proof names (never "the first key"), and exactly
 *   one method in the document has its id;
 * - the method's `controller` is the DID;
 * - the method is listed in `assertionMethod`, by reference (absolute or
 *   relative id) or embedded there;
 * - the method carries one kind of key material, allowed for its type:
 *   `Multikey` (Ed25519 or ML-DSA-44) or `Ed25519VerificationKey2020`
 *   (Ed25519) with `publicKeyMultibase`, or `JsonWebKey2020`, `JsonWebKey` or
 *   `Ed25519VerificationKey2020` with a public Ed25519 `publicKeyJwk` whose
 *   `use`, `key_ops` and `alg`, when present, allow EdDSA signatures;
 * - the key is the algorithm the proof needs, decoded strictly.
 *
 * `verificationMethod` and `assertionMethod` count only when they are lists.
 */

import * as crypto from 'crypto';

import { ed25519PublicKeyFromRaw } from './data-integrity';
import { checkEd25519PublicKey } from './ed25519-strict';
import { b58decode, decode as decodeMultikey, MLDSA44_PUB_PREFIX } from './multikey';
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
//
// A port of vouch/did_web.py (DIDDocument.assertion_key, _key_material and
// DIDDocument.publishes_mldsa44_assertion_key), rule for rule, so a did:web
// document or a did:webvh state gives the same key, or the same refusal, in
// every language.
// ---------------------------------------------------------------------------

function hasOwn(o: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(o, key);
}

/** The member `key` of `o` when `o` has it as its own, else undefined. */
function own(o: Obj, key: string): unknown {
  return hasOwn(o, key) ? o[key] : undefined;
}

/** A list member of the document. Only a JSON list counts: a single value is no list. */
function list(doc: Obj, key: string): unknown[] {
  const v = own(doc, key);
  return Array.isArray(v) ? v : [];
}

function absoluteId(ref: unknown, did: string): string | null {
  if (typeof ref !== 'string' || ref.length === 0) return null;
  return ref.startsWith('#') ? did + ref : ref;
}

/**
 * Every method object: the `verificationMethod` list, then the methods
 * embedded in `assertionMethod`.
 */
function allMethods(doc: Obj): Obj[] {
  const found: Obj[] = [];
  for (const vm of list(doc, 'verificationMethod')) {
    const o = asObj(vm);
    if (o) found.push(o);
  }
  for (const vm of list(doc, 'assertionMethod')) {
    const o = asObj(vm);
    if (o) found.push(o);
  }
  return found;
}

/** The absolute ids `assertionMethod` lists, by reference or embedded. */
function assertionIds(doc: Obj, did: string): string[] {
  const ids: string[] = [];
  for (const ref of list(doc, 'assertionMethod')) {
    const o = asObj(ref);
    const id = absoluteId(o ? own(o, 'id') : ref, did);
    if (id) ids.push(id);
  }
  return ids;
}

export type KeyAlgorithm = 'Ed25519' | 'ML-DSA-44';

// The verification method types and the key algorithms each may carry in
// publicKeyMultibase.
const MULTIBASE_TYPES: ReadonlyMap<string, readonly KeyAlgorithm[]> = new Map<string, readonly KeyAlgorithm[]>([
  ['Multikey', ['Ed25519', 'ML-DSA-44']],
  ['Ed25519VerificationKey2020', ['Ed25519']],
]);
// The types that may carry a publicKeyJwk (Ed25519 only).
// Ed25519VerificationKey2020 with a JWK is the form earlier Vouch Protocol DID
// documents published.
const JWK_TYPES: readonly unknown[] = ['JsonWebKey2020', 'JsonWebKey', 'Ed25519VerificationKey2020'];
const B64URL_NOPAD = /^[A-Za-z0-9_-]*$/;

/**
 * The raw key of a verification method, checked strictly.
 *
 * @throws DidResolutionError the method has no key, more than one kind of key
 *   material, a key of another algorithm, or a malformed key.
 */
function keyMaterial(vm: Obj, algorithm: KeyAlgorithm): Uint8Array {
  const hasMultibase = hasOwn(vm, 'publicKeyMultibase');
  const hasJwk = hasOwn(vm, 'publicKeyJwk');
  if (hasMultibase && hasJwk) throw new DidResolutionError('the verificationMethod carries more than one key');
  const vmType = own(vm, 'type');
  if (hasMultibase) {
    const allowed = typeof vmType === 'string' ? MULTIBASE_TYPES.get(vmType) ?? [] : [];
    if (!allowed.includes(algorithm)) {
      throw new DidResolutionError("the verificationMethod's type cannot carry this key");
    }
    let decoded: { algorithm: string; rawKey: Uint8Array };
    try {
      decoded = decodeMultikey(own(vm, 'publicKeyMultibase') as string);
    } catch {
      throw new DidResolutionError('the publicKeyMultibase is not a well-formed public key');
    }
    if (decoded.algorithm !== algorithm) {
      throw new DidResolutionError(`the verificationMethod holds an ${decoded.algorithm} key, not ${algorithm}`);
    }
    return decoded.rawKey;
  }
  if (hasJwk) {
    if (!JWK_TYPES.includes(vmType) || algorithm !== 'Ed25519') {
      throw new DidResolutionError("the verificationMethod's type cannot carry this key");
    }
    const jwk = asObj(own(vm, 'publicKeyJwk'));
    if (!jwk || own(jwk, 'kty') !== 'OKP' || own(jwk, 'crv') !== 'Ed25519') {
      throw new DidResolutionError('the publicKeyJwk is not an Ed25519 key');
    }
    if (hasOwn(jwk, 'd')) throw new DidResolutionError('the publicKeyJwk carries a private key');
    if (hasOwn(jwk, 'use') && jwk.use !== 'sig') {
      throw new DidResolutionError('the publicKeyJwk is not meant for signatures');
    }
    if (hasOwn(jwk, 'key_ops') && (!Array.isArray(jwk.key_ops) || !jwk.key_ops.includes('verify'))) {
      throw new DidResolutionError('the publicKeyJwk is not meant for verifying signatures');
    }
    if (hasOwn(jwk, 'alg') && jwk.alg !== 'EdDSA' && jwk.alg !== 'Ed25519') {
      throw new DidResolutionError('the publicKeyJwk names another algorithm');
    }
    const x = own(jwk, 'x');
    if (typeof x !== 'string' || x.length !== 43 || !B64URL_NOPAD.test(x)) {
      throw new DidResolutionError('the publicKeyJwk x is not a 32-byte base64url value');
    }
    const raw = Buffer.from(x, 'base64url');
    if (raw.toString('base64url') !== x) throw new DidResolutionError('the publicKeyJwk x is not canonical base64url');
    try {
      checkEd25519PublicKey(new Uint8Array(raw));
    } catch {
      throw new DidResolutionError('the publicKeyJwk is not a usable Ed25519 key');
    }
    return new Uint8Array(raw);
  }
  throw new DidResolutionError('the verificationMethod carries no public key');
}

/**
 * The raw public key a proof names, when `doc` lets `did` use it for
 * assertions. Every rule must hold, or the key is refused:
 *
 * - the document's `id` is exactly `did`;
 * - `vmRef` is `did` plus a fragment (or just the fragment), and exactly one
 *   method in the document has that id (ids written relative to the document,
 *   "#key-1", count), counting the methods embedded in `assertionMethod`;
 * - the method's `controller` is `did`;
 * - the method is listed in `assertionMethod`, by reference (absolute or
 *   relative) or embedded there;
 * - the method carries one kind of key material, of the right kind: `Multikey`
 *   or `Ed25519VerificationKey2020` with `publicKeyMultibase`, or
 *   `JsonWebKey2020` / `JsonWebKey` (or the earlier
 *   `Ed25519VerificationKey2020`) with a public Ed25519 `publicKeyJwk` meant
 *   for signatures;
 * - the key is a well-formed `algorithm` key, decoded strictly.
 *
 * `verificationMethod` and `assertionMethod` count only when they are lists.
 *
 * @throws DidResolutionError with the first rule that failed.
 */
export function assertionKey(doc: Obj, did: string, vmRef: unknown, algorithm: KeyAlgorithm): Uint8Array {
  if (own(doc, 'id') !== did) throw new DidResolutionError("the DID document's id is not the DID");
  const vmId = absoluteId(vmRef, did);
  if (vmId === null || vmId.split('#')[0] !== did || !vmId.includes('#')) {
    throw new DidResolutionError('the verificationMethod is not a key of this DID');
  }
  const matches = allMethods(doc).filter((vm) => absoluteId(own(vm, 'id'), did) === vmId);
  if (matches.length === 0) throw new DidResolutionError('the verificationMethod is not in the DID document');
  if (matches.length > 1) {
    throw new DidResolutionError('the DID document lists the verificationMethod more than once');
  }
  const vm = matches[0];
  if (own(vm, 'controller') !== did) throw new DidResolutionError('the verificationMethod is not controlled by the DID');
  if (!assertionIds(doc, did).includes(vmId)) {
    throw new DidResolutionError('the verificationMethod is not listed in assertionMethod');
  }
  return keyMaterial(vm, algorithm);
}

/**
 * The Ed25519 key that `vmRef` names in `doc`, under the rules of
 * {@link assertionKey}.
 *
 * @throws DidResolutionError the method is missing, not the DID's, not an
 *   assertion key, or not a usable Ed25519 key.
 */
export function ed25519KeyFromDocument(doc: Obj, did: string, vmRef: unknown): crypto.KeyObject {
  const raw = assertionKey(doc, did, vmRef, 'Ed25519');
  try {
    return ed25519PublicKeyFromRaw(raw);
  } catch {
    throw new DidResolutionError('the verificationMethod is not a usable Ed25519 key');
  }
}

/**
 * The ML-DSA-44 key (1312 raw bytes) that `vmRef` names in `doc`, under the
 * rules of {@link assertionKey}: a `Multikey` method with the ML-DSA-44 codec.
 */
export function mldsa44KeyFromDocument(doc: Obj, did: string, vmRef: unknown): Uint8Array {
  return assertionKey(doc, did, vmRef, 'ML-DSA-44');
}

/**
 * True when the document lists, for `did`'s assertions, a method whose
 * `publicKeyMultibase` names the ML-DSA-44 codec. A verifier then requires
 * the post-quantum proof, so it cannot be dropped from a credential.
 *
 * The rule looks at the codec alone: a method listed twice, a method of
 * another type, or a key of the wrong length still counts (the credential then
 * fails for want of a usable post-quantum key, never passes without one). A
 * JWK never counts.
 */
export function publishesMlDsa44Key(doc: Obj, did: string): boolean {
  if (own(doc, 'id') !== did) return false;
  const assertion = assertionIds(doc, did);
  for (const vm of allMethods(doc)) {
    const vmId = absoluteId(own(vm, 'id'), did);
    if (vmId === null || !assertion.includes(vmId) || own(vm, 'controller') !== did) continue;
    const value = own(vm, 'publicKeyMultibase');
    if (typeof value !== 'string' || !value.startsWith('z')) continue;
    let raw: Uint8Array;
    try {
      raw = b58decode(value.slice(1));
    } catch {
      continue;
    }
    if (raw.length >= 2 && raw[0] === MLDSA44_PUB_PREFIX[0] && raw[1] === MLDSA44_PUB_PREFIX[1]) return true;
  }
  return false;
}
