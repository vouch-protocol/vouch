/**
 * Issuer key resolution for the verifier: did:key and did:web.
 *
 * did:key is self-certifying: the key is the multikey after the prefix, so it
 * resolves offline. It must be an Ed25519 public-key codec at its exact length,
 * canonical and not of small order (see ./multikey and ./ed25519-strict).
 *
 * did:web is resolved through the DID document at the URL the DID names (a
 * did:webvh state goes through the same rules), and a key from it is used only
 * when all of this holds (`assertionKey`, the core's port of Python's
 * `DIDDocument.assertion_key`):
 *
 * - the document's `id` is the DID;
 * - the method is the one the proof names (never "the first key"), and exactly
 *   one method in the document has its id;
 * - the method's `controller` is the DID;
 * - the method is listed in `assertionMethod`, by reference (absolute or
 *   relative id) or embedded there;
 * - the method carries one kind of key material, allowed for its type:
 *   `Multikey` (Ed25519, ML-DSA or SLH-DSA) or `Ed25519VerificationKey2020`
 *   (Ed25519) with `publicKeyMultibase`, or `JsonWebKey2020`, `JsonWebKey` or
 *   `Ed25519VerificationKey2020` with a public Ed25519 `publicKeyJwk` whose
 *   `use`, `key_ops` and `alg`, when present, allow EdDSA signatures;
 * - the key is the algorithm the proof needs, decoded strictly.
 *
 * `verificationMethod` and `assertionMethod` count only when they are lists.
 */

import * as crypto from 'crypto';

import { wideNumbersAsZero } from './core';
import { ed25519PublicKeyFromRaw } from './data-integrity';
import { decode as decodeMultikey } from './multikey';
import { proofCall } from './proof-rules';
import { UnusableAnswerError, safeFetchJson, type JsonFetcher } from './safe-fetch';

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

/**
 * An answer came for a DID document, and it is not a JSON object that can be
 * read. A document that could not be fetched is a plain DidResolutionError.
 * @internal
 */
export class UnusableDocumentError extends DidResolutionError {}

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
  const doc = await fetchDidWebDocument(did, fetchJson);
  if (doc.id !== did) throw new DidResolutionError("the DID document's id is not the DID");
  return doc;
}

/**
 * Fetch a did:web DID document as it is, whatever `id` it has. Only for the
 * verifier, which hands it to the core: the core refuses a credential whose
 * issuer's document names another DID, so the document must reach it.
 */
export async function fetchDidWebDocument(did: string, fetchJson?: JsonFetcher): Promise<Obj> {
  const url = didWebToUrl(did);
  let doc: unknown;
  try {
    doc = await (fetchJson ?? ((u: string) => safeFetchJson(u, { strict: true })))(url);
  } catch (error) {
    const Kind =
      error instanceof UnusableAnswerError || error instanceof SyntaxError ? UnusableDocumentError : DidResolutionError;
    throw new Kind('the DID document could not be fetched');
  }
  const o = asObj(doc);
  if (!o) {
    const Kind = doc === null || doc === undefined ? DidResolutionError : UnusableDocumentError;
    throw new Kind('the DID document is not a JSON object');
  }
  return o;
}

// ---------------------------------------------------------------------------
// Keys in a DID document (the rules run in the Rust core)
// ---------------------------------------------------------------------------

/** A key kind: `ML-DSA` takes an ML-DSA key of any level. */
export type KeyAlgorithm = 'Ed25519' | 'ML-DSA' | 'SLH-DSA-SHA2-128s';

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
 * The rules run in the core, with the reference's refusal texts.
 *
 * @throws DidResolutionError with the first rule that failed.
 */
export function assertionKey(doc: Obj, did: string, vmRef: unknown, algorithm: KeyAlgorithm): Uint8Array {
  if (typeof vmRef !== 'string') throw new DidResolutionError('the verificationMethod is not a key of this DID');
  let out: { publicKey: string };
  try {
    out = proofCall<{ publicKey: string }>({
      op: 'documentKey',
      // The rules read no number, so one past 64 bits goes over as 0.
      document: wideNumbersAsZero(doc),
      did,
      verificationMethod: vmRef,
      algorithm,
    });
  } catch (e) {
    throw new DidResolutionError(e instanceof Error ? e.message : String(e));
  }
  return new Uint8Array(Buffer.from(out.publicKey, 'base64'));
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
 * The ML-DSA key (raw bytes, of any level) that `vmRef` names in `doc`, under
 * the rules of {@link assertionKey}: a `Multikey` method with an ML-DSA codec
 * (ML-DSA-44, ML-DSA-65 or ML-DSA-87), written in base64url ("u").
 *
 * @throws DidResolutionError the method is missing, not the DID's, not an
 *   assertion key, or not a usable ML-DSA key.
 *
 * @example
 * ```ts
 * import { encodeMLDSAPublic, generateMLDSAKeyPair, mldsaKeyFromDocument } from '@vouch-protocol-official/sdk';
 *
 * const did = 'did:web:agent.example.com';
 * const { publicKey } = generateMLDSAKeyPair();
 * const doc = {
 *   id: did,
 *   verificationMethod: [
 *     { id: `${did}#key-2`, type: 'Multikey', controller: did, publicKeyMultibase: encodeMLDSAPublic(publicKey) },
 *   ],
 *   assertionMethod: [`${did}#key-2`],
 * };
 * console.log(mldsaKeyFromDocument(doc, did, `${did}#key-2`).length); // 1312, an ML-DSA-44 key
 * ```
 */
export function mldsaKeyFromDocument(doc: Obj, did: string, vmRef: unknown): Uint8Array {
  return assertionKey(doc, did, vmRef, 'ML-DSA');
}

/**
 * True when the document lists, for `did`'s assertions, a method whose
 * `publicKeyMultibase` names an ML-DSA codec (any level). A verifier then requires
 * the post-quantum proof, so it cannot be dropped from a credential.
 *
 * The rule looks at the codec alone: a method listed twice, a method of
 * another type, or a key of the wrong length still counts (the credential then
 * fails for want of a usable post-quantum key, never passes without one). A
 * JWK never counts. Decided in the core.
 *
 * @example
 * ```ts
 * import { encodeMLDSAPublic, generateMLDSAKeyPair, publishesMlDsaKey } from '@vouch-protocol-official/sdk';
 *
 * const did = 'did:web:agent.example.com';
 * const doc = {
 *   id: did,
 *   verificationMethod: [
 *     { id: `${did}#key-2`, type: 'Multikey', controller: did, publicKeyMultibase: encodeMLDSAPublic(generateMLDSAKeyPair().publicKey) },
 *   ],
 *   assertionMethod: [`${did}#key-2`],
 * };
 * console.log(publishesMlDsaKey(doc, did)); // true: its credentials need the ML-DSA proof
 * console.log(publishesMlDsaKey({ id: did }, did)); // false
 * ```
 */
export function publishesMlDsaKey(doc: Obj, did: string): boolean {
  if (typeof did !== 'string') return false;
  try {
    // The rules read no number, so one past 64 bits goes over as 0.
    const document = wideNumbersAsZero(doc);
    return proofCall<{ mldsa: boolean }>({ op: 'documentPublishes', document, did }).mldsa === true;
  } catch {
    // A document the core cannot read: require the post-quantum proof rather
    // than drop it (closed by default).
    return true;
  }
}
