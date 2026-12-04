/**
 * BitstringStatusList implementation for Vouch Protocol.
 *
 * Mirrors `vouch/status_list.py`. Implements credential-level revocation
 * and suspension status per VC-BITSTRING-STATUS-LIST
 * (https://www.w3.org/TR/vc-bitstring-status-list/), referenced in
 * Specification §11.2.
 *
 * Cross-implementation interop is verified against the canonical test
 * vector at `test-vectors/bitstring-status-list/vector.json`.
 */

import * as crypto from 'crypto';
import * as zlib from 'zlib';

import { verifyProof } from './data-integrity';
import { MLDSA44_CRYPTOSUITE_ID, verifyDualProof } from './data-integrity-hybrid';
import {
  ed25519KeyFromDidKey,
  ed25519KeyFromDocument,
  mldsa44KeyFromDocument,
  resolveDidWebDocument,
} from './did-resolve';
import { DEFAULT_WEBVH_RECORD, isDidWebvh, resolveDidWebvhForVerifier, type DidLogFetcher } from './did-webvh';
import { decode as decodeMultikey } from './multikey';
import { safeFetchJson, type JsonFetcher } from './safe-fetch';
import { checkClockSkew, isProtocolTime, resolveNowNs, windowState, ProtocolTimeError } from './timefmt';
import { VC_CONTEXT_V2, VC_TYPE } from './vc';
import { lifetimeMs } from './lifetime';

// BitstringStatusList §4.2: minimum bitstring length is 131,072 bits (16 KiB).
export const DEFAULT_BITSTRING_LENGTH = 131_072;

// BitstringStatusList §4.1
export const STATUS_PURPOSE_REVOCATION = 'revocation';
export const STATUS_PURPOSE_SUSPENSION = 'suspension';
export const STATUS_PURPOSE_MESSAGE = 'message';

export const VALID_STATUS_PURPOSES = [
  STATUS_PURPOSE_REVOCATION,
  STATUS_PURPOSE_SUSPENSION,
  STATUS_PURPOSE_MESSAGE,
] as const;

export type StatusPurpose = (typeof VALID_STATUS_PURPOSES)[number];

export const BITSTRING_STATUS_LIST_CREDENTIAL_TYPE = 'BitstringStatusListCredential';
export const BITSTRING_STATUS_LIST_SUBJECT_TYPE = 'BitstringStatusList';
export const BITSTRING_STATUS_LIST_ENTRY_TYPE = 'BitstringStatusListEntry';

// Multibase prefix for base64url-no-pad per the multibase spec.
export const MULTIBASE_BASE64URL_PREFIX = 'u';

/**
 * The largest bitstring a verifier will decompress (16 MiB, 134,217,728 bits).
 * A gzip member can expand about a thousand times, so the limit is applied
 * while decompressing, never after.
 */
export const MAX_DECODED_BITSTRING_BYTES = 16 * 1024 * 1024;

// statusListIndex is a decimal string with no sign, spaces or leading zeros.
const INDEX_RE = /^(0|[1-9][0-9]*)$/;
const B64URL_RE = /^[A-Za-z0-9_-]*$/;

export class StatusListError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'StatusListError';
  }
}

export interface StatusListOptions {
  statusListId: string;
  statusPurpose?: StatusPurpose;
  length?: number;
}

/**
 * In-memory bitstring for credential status tracking. Bit ordering follows
 * BitstringStatusList §4.2: bit at index `i` is stored at byte `i >> 3`,
 * with bit position `7 - (i % 8)` (most significant bit first within each byte).
 */
export class StatusList {
  readonly statusListId: string;
  readonly statusPurpose: StatusPurpose;
  readonly length: number;
  private bits: Uint8Array;
  private nextIndex: number;

  constructor(opts: StatusListOptions) {
    const purpose = opts.statusPurpose ?? STATUS_PURPOSE_REVOCATION;
    const length = opts.length ?? DEFAULT_BITSTRING_LENGTH;

    if (!opts.statusListId) {
      throw new StatusListError('statusListId is required');
    }
    if (!VALID_STATUS_PURPOSES.includes(purpose)) {
      throw new StatusListError(
        `statusPurpose must be one of ${VALID_STATUS_PURPOSES.join(', ')}, got ${purpose}`
      );
    }
    if (length < DEFAULT_BITSTRING_LENGTH) {
      throw new StatusListError(
        `bitstring length must be at least ${DEFAULT_BITSTRING_LENGTH} ` +
          `per BitstringStatusList §4.2, got ${length}`
      );
    }
    if (length % 8 !== 0) {
      throw new StatusListError(
        `bitstring length must be a multiple of 8, got ${length}`
      );
    }

    this.statusListId = opts.statusListId;
    this.statusPurpose = purpose;
    this.length = length;
    this.bits = new Uint8Array(length / 8);
    this.nextIndex = 0;
  }

  /**
   * Return the next unused index and advance the cursor.
   */
  allocateIndex(): number {
    if (this.nextIndex >= this.length) {
      throw new StatusListError(
        `status list exhausted: all ${this.length} indices allocated`
      );
    }
    const idx = this.nextIndex;
    this.nextIndex += 1;
    return idx;
  }

  setStatus(index: number, value = true): void {
    this.checkIndex(index);
    const byteIdx = index >> 3;
    const bitPos = 7 - (index % 8);
    if (value) {
      this.bits[byteIdx] |= 1 << bitPos;
    } else {
      this.bits[byteIdx] &= (~(1 << bitPos)) & 0xff;
    }
  }

  getStatus(index: number): boolean {
    this.checkIndex(index);
    const byteIdx = index >> 3;
    const bitPos = 7 - (index % 8);
    return (this.bits[byteIdx] & (1 << bitPos)) !== 0;
  }

  revoke(index: number): void {
    this.setStatus(index, true);
  }

  reinstate(index: number): void {
    this.setStatus(index, false);
  }

  isSet(index: number): boolean {
    return this.getStatus(index);
  }

  /**
   * Internal accessor used by the bytes-equality interop test. Returns a
   * defensive copy of the raw bitstring (uncompressed).
   */
  rawBytes(): Uint8Array {
    return new Uint8Array(this.bits);
  }

  /**
   * Return the multibase (base64url, no pad) string of the gzip-compressed
   * bitstring per BitstringStatusList §4.2.
   *
   * The gzip mtime and OS bytes are normalized to fixed values (mtime=0,
   * OS=255) so the encoded output is deterministic across runs and
   * platforms, matching the Python and Go reference implementations.
   */
  encode(): string {
    const compressed = zlib.gzipSync(Buffer.from(this.bits), { level: 9 });
    normalizeGzipHeader(compressed);
    const b64 = base64UrlEncodeNoPad(compressed);
    return MULTIBASE_BASE64URL_PREFIX + b64;
  }

  /**
   * Reconstruct a StatusList from its multibase encoding.
   *
   * Caller is responsible for verifying the Data Integrity proof on the
   * enclosing BitstringStatusListCredential BEFORE calling this method.
   */
  static decode(
    encoded: string,
    statusListId: string,
    statusPurpose: StatusPurpose = STATUS_PURPOSE_REVOCATION
  ): StatusList {
    if (!encoded.startsWith(MULTIBASE_BASE64URL_PREFIX)) {
      throw new StatusListError(
        `encoded list must use multibase prefix '${MULTIBASE_BASE64URL_PREFIX}' (base64url), ` +
          `got '${encoded.slice(0, 1)}'`
      );
    }

    const raw = decodeBitstring(encoded);
    const length = raw.length * 8;

    const lst = new StatusList({
      statusListId,
      statusPurpose,
      length,
    });
    lst.bits = new Uint8Array(raw);
    return lst;
  }

  private checkIndex(index: number): void {
    if (!Number.isInteger(index) || index < 0 || index >= this.length) {
      throw new StatusListError(
        `index ${index} out of range [0, ${this.length})`
      );
    }
  }

  // -----------------------------------------------------------------------
  // Persistence
  // -----------------------------------------------------------------------

  /**
   * Serialize the StatusList to a state object suitable for persistence.
   *
   * The state object carries everything needed to reconstruct the list,
   * including `nextIndex` (which is NOT recoverable from the encoded
   * bitstring alone). Issuers SHOULD persist this state after every
   * revocation or allocation and reload it on startup to avoid
   * re-allocating already-used indices.
   */
  toStateDict(): StatusListStateDict {
    return {
      version: 1,
      statusListId: this.statusListId,
      statusPurpose: this.statusPurpose,
      length: this.length,
      nextIndex: this.nextIndex,
      encodedList: this.encode(),
    };
  }

  /**
   * Reconstruct a StatusList from a state object produced by `toStateDict`.
   */
  static fromStateDict(state: StatusListStateDict): StatusList {
    const required = [
      'statusListId',
      'statusPurpose',
      'length',
      'nextIndex',
      'encodedList',
    ] as const;
    for (const key of required) {
      if (!(key in state)) {
        throw new StatusListError(`state dict missing required key: ${key}`);
      }
    }

    const lst = StatusList.decode(
      state.encodedList,
      state.statusListId,
      state.statusPurpose
    );
    if (lst.length !== state.length) {
      throw new StatusListError(
        `length mismatch: state declares ${state.length}, decoded bitstring has ${lst.length}`
      );
    }
    const nextIndex = state.nextIndex as unknown;
    if (typeof nextIndex !== 'number' || !Number.isInteger(nextIndex)) {
      throw new StatusListError('nextIndex must be an integer');
    }
    if (nextIndex < 0 || nextIndex > lst.length) {
      throw new StatusListError(
        `nextIndex ${nextIndex} out of range [0, ${lst.length}]`
      );
    }
    lst.nextIndex = nextIndex;
    return lst;
  }
}

export interface StatusListStateDict {
  version: 1;
  statusListId: string;
  statusPurpose: StatusPurpose;
  length: number;
  nextIndex: number;
  encodedList: string;
}

export interface BuildStatusListCredentialOptions {
  issuerDid: string;
  statusList: StatusList;
  credentialId?: string;
  validSeconds?: number;
  validFrom?: Date;
}

export interface BitstringStatusListCredential {
  '@context': string[];
  id: string;
  type: string[];
  issuer: string;
  validFrom: string;
  validUntil: string;
  credentialSubject: {
    id: string;
    type: string;
    statusPurpose: StatusPurpose;
    encodedList: string;
  };
  proof?: unknown;
}

/**
 * Construct an unsigned BitstringStatusListCredential VC per W3C
 * BitstringStatusList §4. Caller attaches a Data Integrity proof before
 * publishing at the URL referenced by issued credentials.
 */
export function buildStatusListCredential(
  opts: BuildStatusListCredentialOptions
): BitstringStatusListCredential {
  const issuedAt = opts.validFrom ?? new Date();
  const validSeconds = opts.validSeconds ?? 30 * 24 * 60 * 60;
  const expiresAt = new Date(issuedAt.getTime() + lifetimeMs(validSeconds));
  const listId = opts.credentialId ?? opts.statusList.statusListId;

  return {
    '@context': [VC_CONTEXT_V2],
    id: listId,
    type: [VC_TYPE, BITSTRING_STATUS_LIST_CREDENTIAL_TYPE],
    issuer: opts.issuerDid,
    validFrom: iso(issuedAt),
    validUntil: iso(expiresAt),
    credentialSubject: {
      id: `${listId}#list`,
      type: BITSTRING_STATUS_LIST_SUBJECT_TYPE,
      statusPurpose: opts.statusList.statusPurpose,
      encodedList: opts.statusList.encode(),
    },
  };
}

export interface BuildStatusListEntryOptions {
  statusListCredential: string;
  statusListIndex: number;
  statusPurpose?: StatusPurpose;
  entryId?: string;
}

export interface BitstringStatusListEntry {
  id: string;
  type: string;
  statusPurpose: StatusPurpose;
  statusListIndex: string;
  statusListCredential: string;
}

/**
 * Construct a `credentialStatus` entry for a Vouch Credential, referencing
 * a specific bit index in a published BitstringStatusListCredential.
 */
export function buildStatusListEntry(
  opts: BuildStatusListEntryOptions
): BitstringStatusListEntry {
  const purpose = opts.statusPurpose ?? STATUS_PURPOSE_REVOCATION;
  if (!VALID_STATUS_PURPOSES.includes(purpose)) {
    throw new StatusListError(
      `statusPurpose must be one of ${VALID_STATUS_PURPOSES.join(', ')}, got ${purpose}`
    );
  }
  if (!Number.isInteger(opts.statusListIndex) || opts.statusListIndex < 0) {
    throw new StatusListError('statusListIndex must be a non-negative integer');
  }
  if (!opts.statusListCredential) {
    throw new StatusListError('statusListCredential URL is required');
  }

  return {
    id: opts.entryId ?? `${opts.statusListCredential}#${opts.statusListIndex}`,
    type: BITSTRING_STATUS_LIST_ENTRY_TYPE,
    statusPurpose: purpose,
    statusListIndex: String(opts.statusListIndex),
    statusListCredential: opts.statusListCredential,
  };
}

export interface VerifyStatusOptions {
  credentialStatus: BitstringStatusListEntry | Record<string, unknown>;
  statusListCredential: BitstringStatusListCredential | Record<string, unknown>;
}

/**
 * Verify a credential's status by looking up its bit in a fetched status
 * list credential.
 *
 * Returns true if the bit is set (e.g., revoked, suspended, or message-bit-on),
 * false if the bit is in its default state.
 *
 * This applies the strict profile and reads the bit only. It does not check
 * the list's signature, its issuer or its validity window:
 * {@link checkCredentialStatus} does all of that, and is what a verifier should
 * call.
 *
 * The strict profile: `statusListIndex` is a string matching
 * `^(0|[1-9][0-9]*)$` inside the bitstring; `statusPurpose` is one of the
 * defined purposes on both sides and the two match; the list's `type` is an
 * array containing `BitstringStatusListCredential`; its `id` equals
 * `statusListCredential`; and `encodedList` follows {@link decodeBitstring}.
 *
 * @throws StatusListError on any deviation from the profile.
 */
export function verifyStatus(opts: VerifyStatusOptions): boolean {
  const [bits, index] = locateBit(opts.credentialStatus, opts.statusListCredential);
  return (bits[index >> 3] & (1 << (7 - (index % 8)))) !== 0;
}

function locateBit(credentialStatus: unknown, statusListCredential: unknown): [Uint8Array, number] {
  const cs = asObj(credentialStatus);
  const sl = asObj(statusListCredential);
  if (!cs) throw new StatusListError('credentialStatus must be an object');
  if (!sl) throw new StatusListError('statusListCredential must be an object');

  if (cs.type !== BITSTRING_STATUS_LIST_ENTRY_TYPE) {
    throw new StatusListError(`credentialStatus.type must be ${BITSTRING_STATUS_LIST_ENTRY_TYPE}`);
  }
  const referenced = cs.statusListCredential;
  if (typeof referenced !== 'string' || !referenced) {
    throw new StatusListError('credentialStatus.statusListCredential must be a non-empty string');
  }
  if (typeof sl.id !== 'string' || sl.id !== referenced) {
    throw new StatusListError(
      "status list credential id does not match the credential's statusListCredential"
    );
  }
  const typeField = sl.type;
  if (!Array.isArray(typeField) || !typeField.includes(BITSTRING_STATUS_LIST_CREDENTIAL_TYPE)) {
    throw new StatusListError(
      `status list type must be an array containing ${BITSTRING_STATUS_LIST_CREDENTIAL_TYPE}`
    );
  }
  const subject = asObj(sl.credentialSubject);
  if (!subject) throw new StatusListError('status list credentialSubject must be an object');
  if (subject.type !== BITSTRING_STATUS_LIST_SUBJECT_TYPE) {
    throw new StatusListError(`credentialSubject.type must be ${BITSTRING_STATUS_LIST_SUBJECT_TYPE}`);
  }
  const declared = cs.statusPurpose;
  if (typeof declared !== 'string' || !(VALID_STATUS_PURPOSES as readonly string[]).includes(declared)) {
    throw new StatusListError(
      `credentialStatus.statusPurpose must be one of ${VALID_STATUS_PURPOSES.join(', ')}`
    );
  }
  if (declared !== subject.statusPurpose) {
    throw new StatusListError(
      'statusPurpose of the credential entry and of the status list do not match'
    );
  }
  // One bit per credential: any other statusSize, on the entry or the list,
  // is a profile this does not read.
  if (('statusSize' in cs && cs.statusSize !== 1) || ('statusSize' in subject && subject.statusSize !== 1)) {
    throw new StatusListError('statusSize other than 1 is not supported');
  }
  const rawIndex = cs.statusListIndex;
  if (typeof rawIndex !== 'string' || !INDEX_RE.test(rawIndex)) {
    throw new StatusListError(
      'statusListIndex must be a decimal string with no sign, spaces or leading zeros'
    );
  }
  if (rawIndex.length > 10) throw new StatusListError('statusListIndex is out of range');
  const index = Number(rawIndex);

  const bits = decodeBitstring(subject.encodedList);
  if (index >= bits.length * 8) {
    throw new StatusListError(`statusListIndex ${index} is out of range [0, ${bits.length * 8})`);
  }
  return [bits, index];
}

/**
 * Decode an `encodedList` under the strict profile.
 *
 * The value must be the multibase prefix `u` followed by base64url with no
 * padding and canonical trailing bits. It must hold exactly one gzip member
 * and nothing after it (RFC 1952: compression method 8, no reserved flag bits,
 * a correct header CRC when one is present, a correct CRC-32 and size). The
 * member decompresses to at most 16 MiB (the limit is enforced while
 * decompressing), and the bitstring must be at least 131,072 bits long.
 *
 * @throws StatusListError on any deviation from the profile.
 */
export function decodeBitstring(encoded: unknown): Uint8Array {
  if (typeof encoded !== 'string' || !encoded) {
    throw new StatusListError('encodedList must be a non-empty string');
  }
  if (!encoded.startsWith(MULTIBASE_BASE64URL_PREFIX)) {
    throw new StatusListError(
      `encodedList must use multibase prefix '${MULTIBASE_BASE64URL_PREFIX}' (base64url)`
    );
  }
  const payload = encoded.slice(1);
  if (!B64URL_RE.test(payload) || payload.length % 4 === 1) {
    throw new StatusListError('encodedList is not base64url without padding');
  }
  const gz = Buffer.from(payload, 'base64url');
  if (gz.toString('base64url') !== payload) {
    throw new StatusListError('encodedList has non-canonical base64url trailing bits');
  }

  const headerLength = gzipHeaderLength(gz);
  let out: Buffer;
  let consumed: number;
  try {
    const r = zlib.inflateRawSync(gz.subarray(headerLength), {
      info: true,
      maxOutputLength: MAX_DECODED_BITSTRING_BYTES,
    }) as unknown as { buffer: Buffer; engine: { bytesWritten: number } };
    out = r.buffer;
    consumed = r.engine.bytesWritten;
  } catch (err) {
    if (err instanceof RangeError) {
      throw new StatusListError(
        `decoded bitstring is larger than ${MAX_DECODED_BITSTRING_BYTES} bytes`
      );
    }
    throw new StatusListError('encodedList is not a valid gzip member');
  }
  const trailerAt = headerLength + consumed;
  if (gz.length < trailerAt + 8) throw new StatusListError('encodedList gzip member is truncated');
  if (gz.length > trailerAt + 8) throw new StatusListError('encodedList has data after its gzip member');
  if (gz.readUInt32LE(trailerAt) !== crc32(out) || gz.readUInt32LE(trailerAt + 4) !== out.length >>> 0) {
    throw new StatusListError('encodedList gzip member fails its CRC-32 or size check');
  }
  if (out.length * 8 < DEFAULT_BITSTRING_LENGTH) {
    throw new StatusListError(
      `decoded bitstring length ${out.length * 8} is below the protocol minimum ` +
        `(${DEFAULT_BITSTRING_LENGTH})`
    );
  }
  return new Uint8Array(out);
}

/** Length of an RFC 1952 member header, checking every field on the way. */
function gzipHeaderLength(gz: Buffer): number {
  const bad = (): never => {
    throw new StatusListError('encodedList is not a valid gzip member');
  };
  if (gz.length < 18 || gz[0] !== 0x1f || gz[1] !== 0x8b || gz[2] !== 8) bad();
  const flg = gz[3];
  if (flg & 0xe0) bad(); // reserved flag bits
  let at = 10;
  if (flg & 0x04) {
    // FEXTRA
    if (gz.length < at + 2) bad();
    at += 2 + gz.readUInt16LE(at);
  }
  for (const bit of [0x08, 0x10]) {
    // FNAME, FCOMMENT: zero-terminated
    if (flg & bit) {
      const end = gz.indexOf(0, at);
      if (end < 0) bad();
      at = end + 1;
    }
  }
  if (flg & 0x02) {
    // FHCRC: low 16 bits of the CRC-32 of the header so far
    if (gz.length < at + 2) bad();
    if (gz.readUInt16LE(at) !== (crc32(gz.subarray(0, at)) & 0xffff)) bad();
    at += 2;
  }
  if (at > gz.length) bad();
  return at;
}

let CRC_TABLE: Uint32Array | null = null;

function crc32(data: Uint8Array): number {
  if (!CRC_TABLE) {
    CRC_TABLE = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      CRC_TABLE[n] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i++) crc = CRC_TABLE[(crc ^ data[i]) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function asObj(v: unknown): Record<string, unknown> | null {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

// ---------------------------------------------------------------------------
// Full status check for a credential (verifier side)
// ---------------------------------------------------------------------------

export const STATUS_OK = 'status_ok';
export const STATUS_NONE = 'no_status';
export const STATUS_REVOKED = 'revoked';
export const STATUS_SUSPENDED = 'suspended';
export const STATUS_UNAVAILABLE = 'status_unavailable';

/** A credential may list several status entries; more than this is refused. */
export const MAX_STATUS_ENTRIES = 8;

/** Largest status list credential fetched by the default fetcher (5 MiB). */
export const MAX_STATUS_LIST_BYTES = 5 * 1024 * 1024;

export interface StatusCheckResult {
  /** True when the credential may be accepted on status grounds. */
  ok: boolean;
  /** `status_ok`, `no_status`, `revoked`, `suspended` or `status_unavailable`. */
  reason: string;
  /** A short fixed explanation. Never a fetched body or a fetch error. */
  detail: string;
}

/**
 * `(issuer DID, verificationMethod id) -> key` for a status list proof: a
 * KeyObject, a Multikey string or an Ed25519 JWK for the Ed25519 proof, raw
 * 1312 bytes or a Multikey for an ML-DSA-44 proof. Return null (or throw) when
 * the method is not one of the issuer's assertionMethod keys.
 */
export type StatusKeyResolver = (
  issuer: string,
  verificationMethod: string
) => unknown | Promise<unknown>;

export interface CheckCredentialStatusOptions {
  /** `url -> status list credential`. Must throw on failure. Default: a safe https fetch. */
  fetchStatusList?: JsonFetcher;
  /**
   * Default: did:key offline, did:web through the DID document, did:webvh
   * through the latest state of its verified log (assertionMethod keys only).
   */
  keyResolver?: StatusKeyResolver;
  /** Fetcher for did:web DID documents used by the default key resolver. */
  fetchDidDocument?: JsonFetcher;
  /** Fetcher for did:webvh logs (raw bytes) used by the default key resolver. */
  fetchDidLog?: DidLogFetcher;
  /** The verifier's clock (default: now). */
  now?: Date | string;
  /** Tolerance on the list's validity window, 0 to 120 (default 30). */
  clockSkewSeconds?: number;
}

class Unavailable extends Error {}

function issuerId(v: unknown): string | null {
  if (typeof v === 'string' && v) return v;
  const o = asObj(v);
  return o && typeof o.id === 'string' && o.id ? o.id : null;
}

/**
 * The default status-list key resolver: did:key offline, did:web via its
 * document, did:webvh via the latest state of its verified log, checked
 * against {@link DEFAULT_WEBVH_RECORD} so a rolled-back log is refused (a state
 * read over the default fetch is reused as the verifiers reuse it). Each
 * prefix keeps its trailing colon, so a did:webvh issuer never takes the
 * did:web path.
 */
export function defaultStatusKeyResolver(
  fetchDidDocument?: JsonFetcher,
  fetchDidLog?: DidLogFetcher
): StatusKeyResolver {
  const docs = new Map<string, Promise<Record<string, unknown>>>();
  return async (issuer: string, vm: string) => {
    if (issuer.startsWith('did:key:')) return ed25519KeyFromDidKey(issuer);
    const webvh = isDidWebvh(issuer);
    if (!webvh && !issuer.startsWith('did:web:')) return null;
    let doc = docs.get(issuer);
    if (!doc) {
      doc = webvh
        ? resolveDidWebvhForVerifier(issuer, {
            record: DEFAULT_WEBVH_RECORD,
            fetch: fetchDidLog,
            keep: fetchDidLog === undefined,
          }).then((resolution) => resolution.document)
        : resolveDidWebDocument(issuer, fetchDidDocument);
      docs.set(issuer, doc);
    }
    const d = await doc;
    try {
      return ed25519KeyFromDocument(d, issuer, vm);
    } catch {
      return mldsa44KeyFromDocument(d, issuer, vm);
    }
  };
}

function coerceEd25519(key: unknown): crypto.KeyObject | null {
  try {
    if (key instanceof crypto.KeyObject) return key.asymmetricKeyType === 'ed25519' ? key : null;
    if (typeof key === 'string' && key.startsWith('z')) {
      const { algorithm, rawKey } = decodeMultikey(key);
      if (algorithm !== 'Ed25519') return null;
      return crypto.createPublicKey({
        key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(rawKey).toString('base64url') } as crypto.JsonWebKey,
        format: 'jwk',
      });
    }
    const jwk = asObj(key);
    if (jwk && jwk.kty === 'OKP' && jwk.crv === 'Ed25519' && typeof jwk.x === 'string' && !('d' in jwk)) {
      return crypto.createPublicKey({ key: jwk as crypto.JsonWebKey, format: 'jwk' });
    }
  } catch {
    return null;
  }
  return null;
}

function coerceMlDsa44(key: unknown): Uint8Array | null {
  if (key instanceof Uint8Array) return key.length === 1312 ? key : null;
  if (typeof key === 'string' && key.startsWith('z')) {
    try {
      const { algorithm, rawKey } = decodeMultikey(key);
      return algorithm === 'ML-DSA-44' ? rawKey : null;
    } catch {
      return null;
    }
  }
  return null;
}

async function resolveKey(resolver: StatusKeyResolver, issuer: string, vm: string): Promise<unknown> {
  try {
    return await resolver(issuer, vm);
  } catch {
    throw new Unavailable('no key to check the status list signature with');
  }
}

async function checkListProof(
  lst: Record<string, unknown>,
  issuer: string,
  resolver: StatusKeyResolver
): Promise<void> {
  const raw = lst.proof;
  const proofs: unknown[] = asObj(raw) ? [raw] : Array.isArray(raw) ? raw : [];
  if (proofs.length === 0 || proofs.length > 2) throw new Unavailable('status list has no usable proof');
  for (const p of proofs) {
    const o = asObj(p);
    if (!o) throw new Unavailable('status list proof is malformed');
    if (o.proofPurpose !== 'assertionMethod') {
      throw new Unavailable('status list proof purpose is not assertionMethod');
    }
    if (typeof o.verificationMethod !== 'string' || o.verificationMethod.split('#')[0] !== issuer) {
      throw new Unavailable('status list proof is not made by the credential issuer');
    }
  }
  if (proofs.length === 1) {
    const vm = (proofs[0] as Record<string, unknown>).verificationMethod as string;
    const key = coerceEd25519(await resolveKey(resolver, issuer, vm));
    if (!key) throw new Unavailable('no key to check the status list signature with');
    let ok = false;
    try {
      ok = verifyProof(lst, key);
    } catch {
      ok = false;
    }
    if (!ok) throw new Unavailable('status list signature does not verify');
    return;
  }
  let ed: crypto.KeyObject | null = null;
  let ml: Uint8Array | null = null;
  for (const p of proofs as Record<string, unknown>[]) {
    const vm = p.verificationMethod as string;
    if (p.cryptosuite === 'eddsa-jcs-2022' && ed === null) {
      ed = coerceEd25519(await resolveKey(resolver, issuer, vm));
    } else if (p.cryptosuite === MLDSA44_CRYPTOSUITE_ID && ml === null) {
      ml = coerceMlDsa44(await resolveKey(resolver, issuer, vm));
    } else {
      throw new Unavailable('status list proof set is not one Ed25519 and one ML-DSA-44 proof');
    }
  }
  if (!ed || !ml) throw new Unavailable('no key to check the status list signature with');
  let ok = false;
  try {
    ok = verifyDualProof(lst, ed, ml);
  } catch {
    ok = false;
  }
  if (!ok) throw new Unavailable('status list signature does not verify');
}

async function checkList(
  lst: unknown,
  issuer: string,
  resolver: StatusKeyResolver,
  nowNs: bigint,
  skew: number
): Promise<void> {
  const o = asObj(lst);
  if (!o) throw new Unavailable('status list is not a JSON object');
  if (issuerId(o.issuer) !== issuer) throw new Unavailable('status list issuer is not the credential issuer');
  // A bound that is present must be a time: null is malformed, not open.
  if (('validFrom' in o && o.validFrom === null) || ('validUntil' in o && o.validUntil === null)) {
    throw new Unavailable('status list validity window is malformed');
  }
  let state: string;
  try {
    state = windowState(nowNs, o.validFrom, o.validUntil, skew);
  } catch {
    throw new Unavailable('status list validity window is malformed');
  }
  if (state !== 'ok') throw new Unavailable(`status list is ${state.replace(/_/g, ' ')}`);
  for (const p of (Array.isArray(o.proof) ? o.proof : [o.proof]) as unknown[]) {
    const proof = asObj(p);
    if (!proof) continue; // checkListProof refuses it
    if ('created' in proof) {
      // A list cannot have been signed after the verifier's now.
      let c: string;
      try {
        if (!isProtocolTime(proof.created)) throw new Error('bad');
        c = windowState(nowNs, proof.created, null, skew);
      } catch {
        throw new Unavailable("status list proof's created is not a valid time");
      }
      if (c !== 'ok') throw new Unavailable('status list proof was created after now');
    }
    if ('expires' in proof) {
      let s: string;
      try {
        if (proof.expires === null) throw new Error('null');
        s = windowState(nowNs, null, proof.expires, skew);
      } catch {
        throw new Unavailable("status list proof's expires is not a valid time");
      }
      if (s !== 'ok') throw new Unavailable('status list proof expired');
    }
  }
  await checkListProof(o, issuer, resolver);
}

/**
 * Check every status entry a credential carries, failing closed. Mirrors
 * `vouch.status_list.check_credential_status`.
 *
 * For each `credentialStatus` entry (one object, or an array of them):
 *
 * 1. The entry must be a `BitstringStatusListEntry`; any other type cannot be
 *    checked, so the result is `status_unavailable`.
 * 2. The status list credential is fetched (https only, no redirects, a total
 *    deadline and a 5 MiB cap, unless the caller passes its own fetcher).
 * 3. The list's issuer must equal the credential's issuer, now must fall in the
 *    list's validity window, and every proof on the list must use
 *    `proofPurpose: assertionMethod` with a verificationMethod of the issuer's
 *    DID and verify with the key the resolver returns for it.
 * 4. The strict profile of {@link verifyStatus} is applied and the bit read. A
 *    set `revocation` bit gives `revoked`, a set `suspension` bit gives
 *    `suspended`; a `message` bit does not refuse.
 *
 * Any failure along the way gives `status_unavailable`. Nothing is cached, so
 * a later call tries again.
 *
 * @throws ProtocolTimeError `now` or the skew is not acceptable (a caller
 *   error, not a status result).
 */
export async function checkCredentialStatus(
  credential: unknown,
  opts: CheckCredentialStatusOptions = {}
): Promise<StatusCheckResult> {
  const nowNs = resolveNowNs(opts.now);
  const skew = checkClockSkew(opts.clockSkewSeconds ?? 30);
  const cred = asObj(credential);
  if (!cred) return { ok: false, reason: STATUS_UNAVAILABLE, detail: 'credential is not an object' };
  if (!('credentialStatus' in cred)) {
    return { ok: true, reason: STATUS_NONE, detail: 'credential carries no status entry' };
  }
  const raw = cred.credentialStatus;
  const entries: unknown[] = asObj(raw) ? [raw] : Array.isArray(raw) ? raw : [];
  if (entries.length === 0) {
    return { ok: false, reason: STATUS_UNAVAILABLE, detail: 'credentialStatus is malformed' };
  }
  if (entries.length > MAX_STATUS_ENTRIES) {
    return { ok: false, reason: STATUS_UNAVAILABLE, detail: 'too many credentialStatus entries' };
  }
  const issuer = issuerId(cred.issuer);
  if (!issuer) return { ok: false, reason: STATUS_UNAVAILABLE, detail: 'credential has no issuer' };

  const fetchList: JsonFetcher =
    opts.fetchStatusList ?? ((url: string) => safeFetchJson(url, { maxBytes: MAX_STATUS_LIST_BYTES }));
  const resolver = opts.keyResolver ?? defaultStatusKeyResolver(opts.fetchDidDocument, opts.fetchDidLog);
  const lists = new Map<string, unknown>();
  for (const e of entries) {
    const entry = asObj(e);
    if (!entry || entry.type !== BITSTRING_STATUS_LIST_ENTRY_TYPE) {
      return { ok: false, reason: STATUS_UNAVAILABLE, detail: 'credentialStatus entry type is not supported' };
    }
    const url = entry.statusListCredential;
    if (typeof url !== 'string' || !url) {
      return { ok: false, reason: STATUS_UNAVAILABLE, detail: 'credentialStatus is malformed' };
    }
    let isSet: boolean;
    try {
      if (!lists.has(url)) {
        let lst: unknown;
        try {
          lst = await fetchList(url);
        } catch {
          throw new Unavailable('status list could not be fetched');
        }
        lists.set(url, lst);
        await checkList(lst, issuer, resolver, nowNs, skew);
      }
      try {
        isSet = verifyStatus({
          credentialStatus: entry,
          statusListCredential: lists.get(url) as Record<string, unknown>,
        });
      } catch {
        throw new Unavailable('status list does not match the strict profile');
      }
    } catch (err) {
      if (err instanceof Unavailable) {
        return { ok: false, reason: STATUS_UNAVAILABLE, detail: err.message };
      }
      if (err instanceof ProtocolTimeError) throw err;
      return { ok: false, reason: STATUS_UNAVAILABLE, detail: 'status could not be established' };
    }
    if (isSet) {
      if (entry.statusPurpose === STATUS_PURPOSE_REVOCATION) {
        return { ok: false, reason: STATUS_REVOKED, detail: 'credential is revoked' };
      }
      if (entry.statusPurpose === STATUS_PURPOSE_SUSPENSION) {
        return { ok: false, reason: STATUS_SUSPENDED, detail: 'credential is suspended' };
      }
    }
  }
  return { ok: true, reason: STATUS_OK, detail: 'every status entry checked' };
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

/**
 * Normalize the gzip header for deterministic output across platforms.
 *
 * Bytes 0-3 are magic + CM + FLG (preserved).
 * Bytes 4-7 are MTIME, forced to 0 (Node already defaults to 0; defensive).
 * Byte 8 is XFL (compression flags), preserved as Node produces it.
 * Byte 9 is OS, forced to 0xff (unknown) to match Python's `gzip.compress`
 *  and Go's `compress/gzip` defaults. Node sets this to a platform-specific
 *  value (e.g., 0x03 for Unix) which prevents byte-identical cross-platform
 *  output without normalization.
 */
function normalizeGzipHeader(buf: Buffer): void {
  if (buf.length < 10) {
    return;
  }
  buf[4] = 0;
  buf[5] = 0;
  buf[6] = 0;
  buf[7] = 0;
  buf[9] = 0xff;
}

function base64UrlEncodeNoPad(buf: Buffer): string {
  return buf.toString('base64url');
}

function iso(d: Date): string {
  return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
}
