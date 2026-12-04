/**
 * The SPIFFE bridge for Node.js: a SPIFFE ID read from an mTLS peer, a signed
 * binding between an agent's DID and its SPIFFE ID, and the check a guard
 * runs with them. Mirrors `vouch.identity.spiffe` (Python) and
 * `go-sidecar/spiffe`, with the same reason codes and the same binding bytes
 * (the shared vector is `test-vectors/spiffe/binding.json`).
 *
 * What this module does not do: fetch an SVID from the SPIFFE Workload API
 * (no maintained Node.js library exists, and this package adds no
 * dependencies), or check an SVID chain itself. Node's TLS layer checks the
 * client's chain against the trust bundle you give `tls.createServer`
 * (`ca`, `requestCert: true`); this module reads the SPIFFE ID from the
 * certificate Node reports as verified, and only then.
 *
 * Usage (see `examples/spiffe-peer-guard.ts` for one that runs):
 * ```ts
 * import { SpiffeBindings, issueBinding, peerSpiffeIdFromSocket } from '@vouch-protocol-official/sdk';
 *
 * const binding = issueBinding({ did, verificationMethod: `${did}#key-1`, privateKey }, 'spiffe://example.org/ns/prod/sa/agent');
 * const bindings = new SpiffeBindings([binding], { trustDomains: ['example.org'] });
 * // per request, on a tls server with requestCert: true
 * const peer = peerSpiffeIdFromSocket(req.socket, { trustDomains: ['example.org'] });
 * ```
 */

import * as crypto from 'crypto';
import { randomUUID } from 'crypto';

import { buildProof, ed25519RawPublicKey, verifyProof } from './data-integrity';
import { ed25519KeyFromDidKey } from './did-resolve';
import { canonicalize } from './jcs';
import { formatProtocolTime, isProtocolTime, parseProtocolTime, windowState, checkClockSkew } from './timefmt';

export const BINDING_TYPE = 'VouchSpiffeBinding';
export const DEFAULT_BINDING_SECONDS = 24 * 3600;
export const MAX_BINDING_SECONDS = 30 * 24 * 3600;

export const REASON_SPIFFE_ID_MALFORMED = 'spiffe_id_malformed';
export const REASON_SVID_MALFORMED = 'svid_malformed';
export const REASON_SVID_EXPIRED = 'svid_expired';
export const REASON_SVID_NOT_YET_VALID = 'svid_not_yet_valid';
export const REASON_SVID_UNTRUSTED = 'svid_untrusted';
export const REASON_TRUST_DOMAIN = 'trust_domain_not_accepted';
export const REASON_BINDING_MALFORMED = 'binding_malformed';
export const REASON_BINDING_KEY_UNRESOLVED = 'binding_key_unresolved';
export const REASON_BINDING_SIGNATURE = 'binding_signature_invalid';
export const REASON_BINDING_EXPIRED = 'binding_expired';
export const REASON_BINDING_NOT_YET_VALID = 'binding_not_yet_valid';
export const REASON_BINDING_TOO_LONG = 'binding_lifetime_too_long';
export const REASON_BINDING_WRONG_AGENT = 'binding_names_another_agent';

export const DETAIL_NO_PEER = 'no SPIFFE ID from the mTLS peer';
export const DETAIL_PEER_MALFORMED = 'the mTLS peer SPIFFE ID is malformed';
export const DETAIL_TRUST_DOMAIN = 'the mTLS peer trust domain is not accepted';
export const DETAIL_NO_BINDING = 'no SPIFFE binding for this issuer';
export const DETAIL_BINDING_INVALID = 'the SPIFFE binding did not verify';
export const DETAIL_MISMATCH = 'the mTLS peer SPIFFE ID does not match the binding';

const VC_CONTEXT_V2 = 'https://www.w3.org/ns/credentials/v2';
const VOUCH_CONTEXT_V1 = 'https://vouch-protocol.com/contexts/v1';

/** A SPIFFE ID, SVID or binding was refused. `reason` is a fixed code. */
export class SpiffeError extends Error {
  readonly reason: string;
  constructor(reason: string) {
    super(reason);
    this.name = 'SpiffeError';
    this.reason = reason;
  }
}

// ---------------------------------------------------------------------------
// SPIFFE IDs
// ---------------------------------------------------------------------------

const TRUST_DOMAIN = /^[a-z0-9._-]{1,255}$/;
const SEGMENT = /^[A-Za-z0-9._-]+$/;
const MAX_ID_BYTES = 2048;

export interface SpiffeId {
  trustDomain: string;
  path: string;
}

/**
 * Parse a SPIFFE ID the way the SPIFFE standard writes it: `spiffe://` in
 * lower case, a trust domain of lower-case letters, digits, `.`, `-` and `_`,
 * and an empty path or `/` segments (none `.` or `..`, no trailing slash). No
 * port, user, query or fragment. At most 2048 bytes.
 *
 * @throws SpiffeError `spiffe_id_malformed`
 */
export function parseSpiffeId(value: unknown): SpiffeId {
  if (typeof value !== 'string' || Buffer.byteLength(value, 'utf8') > MAX_ID_BYTES) {
    throw new SpiffeError(REASON_SPIFFE_ID_MALFORMED);
  }
  const prefix = 'spiffe://';
  if (!value.startsWith(prefix)) throw new SpiffeError(REASON_SPIFFE_ID_MALFORMED);
  const rest = value.slice(prefix.length);
  const slash = rest.indexOf('/');
  const domain = slash < 0 ? rest : rest.slice(0, slash);
  if (!TRUST_DOMAIN.test(domain)) throw new SpiffeError(REASON_SPIFFE_ID_MALFORMED);
  if (slash >= 0) {
    for (const segment of rest.slice(slash + 1).split('/')) {
      if (!SEGMENT.test(segment) || segment === '.' || segment === '..') {
        throw new SpiffeError(REASON_SPIFFE_ID_MALFORMED);
      }
    }
    return { trustDomain: domain, path: rest.slice(slash) };
  }
  return { trustDomain: domain, path: '' };
}

/** A SPIFFE ID that names a workload: it must have a path. */
function workloadId(value: unknown): SpiffeId {
  const parsed = parseSpiffeId(value);
  if (!parsed.path) throw new SpiffeError(REASON_SPIFFE_ID_MALFORMED);
  return parsed;
}

function idText(id: SpiffeId): string {
  return `spiffe://${id.trustDomain}${id.path}`;
}

function acceptedDomains(trustDomains: Iterable<string> | string | null | undefined): Set<string> | null {
  if (trustDomains === null || trustDomains === undefined) return null;
  const list = typeof trustDomains === 'string' ? [trustDomains] : Array.from(trustDomains);
  const out = new Set<string>();
  for (const td of list) {
    if (typeof td !== 'string' || !TRUST_DOMAIN.test(td)) {
      throw new TypeError('trustDomains must be SPIFFE trust domain names, such as example.org');
    }
    out.add(td);
  }
  return out;
}

// ---------------------------------------------------------------------------
// The mTLS peer
// ---------------------------------------------------------------------------

interface Tlv {
  tag: number;
  start: number;
  end: number;
}

/** Read one definite-length DER element at `offset`, inside `limit`. */
function readTlv(buf: Uint8Array, offset: number, limit: number): Tlv {
  if (offset + 2 > limit) throw new SpiffeError(REASON_SVID_MALFORMED);
  const tag = buf[offset];
  if ((tag & 0x1f) === 0x1f) throw new SpiffeError(REASON_SVID_MALFORMED); // high tag numbers are not used here
  let length = buf[offset + 1];
  let at = offset + 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4 || at + count > limit) throw new SpiffeError(REASON_SVID_MALFORMED);
    // DER writes the shortest length: no leading zero byte, and the long form only from 128 up.
    if (buf[at] === 0) throw new SpiffeError(REASON_SVID_MALFORMED);
    length = 0;
    for (let i = 0; i < count; i++) length = length * 256 + buf[at + i];
    if (length < 0x80) throw new SpiffeError(REASON_SVID_MALFORMED);
    at += count;
  }
  if (at + length > limit) throw new SpiffeError(REASON_SVID_MALFORMED);
  return { tag, start: at, end: at + length };
}

/** The elements directly inside a constructed element. */
function children(buf: Uint8Array, parent: Tlv): Tlv[] {
  const out: Tlv[] = [];
  let at = parent.start;
  while (at < parent.end) {
    const item = readTlv(buf, at, parent.end);
    out.push(item);
    at = item.end;
  }
  return out;
}

const SAN_OID = Uint8Array.from([0x55, 0x1d, 0x11]); // 2.5.29.17
const BASIC_CONSTRAINTS_OID = Uint8Array.from([0x55, 0x1d, 0x13]); // 2.5.29.19
const KEY_USAGE_OID = Uint8Array.from([0x55, 0x1d, 0x0f]); // 2.5.29.15

function sameBytes(buf: Uint8Array, item: Tlv, want: Uint8Array): boolean {
  if (item.end - item.start !== want.length) return false;
  for (let i = 0; i < want.length; i++) if (buf[item.start + i] !== want[i]) return false;
  return true;
}

/** The URI SANs of a certificate, from its DER, and whether it says it is a CA. */
function certificateNames(der: Uint8Array): { uris: string[]; ca: boolean; keyUsage: number | null } {
  const cert = readTlv(der, 0, der.length);
  if (cert.tag !== 0x30 || cert.end !== der.length) throw new SpiffeError(REASON_SVID_MALFORMED);
  const tbsItem = children(der, cert)[0];
  if (!tbsItem || tbsItem.tag !== 0x30) throw new SpiffeError(REASON_SVID_MALFORMED);
  const uris: string[] = [];
  let sanSeen = false;
  let ca = false;
  let keyUsage: number | null = null;
  for (const field of children(der, tbsItem)) {
    if (field.tag !== 0xa3) continue; // [3] extensions
    const list = children(der, field)[0];
    if (!list || list.tag !== 0x30) throw new SpiffeError(REASON_SVID_MALFORMED);
    for (const ext of children(der, list)) {
      if (ext.tag !== 0x30) throw new SpiffeError(REASON_SVID_MALFORMED);
      const parts = children(der, ext);
      const oid = parts[0];
      const value = parts[parts.length - 1];
      if (!oid || oid.tag !== 0x06 || !value || value.tag !== 0x04) throw new SpiffeError(REASON_SVID_MALFORMED);
      if (sameBytes(der, oid, SAN_OID)) {
        if (sanSeen) throw new SpiffeError(REASON_SVID_MALFORMED); // a second SAN extension
        sanSeen = true;
        const names = readTlv(der, value.start, value.end);
        if (names.tag !== 0x30 || names.end !== value.end) throw new SpiffeError(REASON_SVID_MALFORMED);
        for (const name of children(der, names)) {
          if (name.tag !== 0x86) continue; // uniformResourceIdentifier
          const bytes = der.subarray(name.start, name.end);
          for (const b of bytes) if (b < 0x21 || b > 0x7e) throw new SpiffeError(REASON_SVID_MALFORMED);
          uris.push(Buffer.from(bytes).toString('latin1'));
        }
      } else if (sameBytes(der, oid, KEY_USAGE_OID)) {
        if (keyUsage !== null) throw new SpiffeError(REASON_SVID_MALFORMED);
        const bits = readTlv(der, value.start, value.end);
        // BIT STRING: an unused-bits byte, then the first byte holds digitalSignature (0x80), keyCertSign (0x04), cRLSign (0x02).
        if (bits.tag !== 0x03 || bits.end !== value.end || bits.end - bits.start < 2) throw new SpiffeError(REASON_SVID_MALFORMED);
        keyUsage = der[bits.start + 1];
      } else if (sameBytes(der, oid, BASIC_CONSTRAINTS_OID)) {
        const body = readTlv(der, value.start, value.end);
        const flag = body.tag === 0x30 ? children(der, body)[0] : undefined;
        if (flag && flag.tag === 0x01 && der[flag.start] !== 0) ca = true;
      }
    }
  }
  return { uris, ca, keyUsage };
}

/** A trust bundle's authority: a PEM string, DER bytes or a certificate. */
export type BundleCertificate = string | Uint8Array | crypto.X509Certificate;

export interface PeerSpiffeOptions {
  /**
   * The trust bundle of each trust domain you accept: `{ 'example.org': [ca, ...] }`
   * or a Map. Required. A leaf is accepted only when it chains to an authority of the
   * trust domain its own SPIFFE ID names, so a certificate authority of one domain (or a
   * federated partner) cannot mint IDs for another.
   */
  bundles: ReadonlyMap<string, readonly BundleCertificate[]> | Readonly<Record<string, readonly BundleCertificate[]>>;
}

function toCertificate(value: BundleCertificate): crypto.X509Certificate {
  try {
    return value instanceof crypto.X509Certificate ? value : new crypto.X509Certificate(typeof value === 'string' ? value : Buffer.from(value));
  } catch {
    throw new TypeError('a bundle authority must be a PEM or DER certificate');
  }
}

const MAX_CHAIN_DEPTH = 8;
const KEY_USAGE_DIGITAL_SIGNATURE = 0x80;
const KEY_USAGE_CERT_OR_CRL_SIGN = 0x04 | 0x02;

function validAt(cert: crypto.X509Certificate, now: Date): boolean {
  return Date.parse(cert.validFrom) <= now.getTime() && now.getTime() <= Date.parse(cert.validTo);
}

/**
 * Reads the SPIFFE ID of an mTLS peer and ties it to its trust domain's bundle.
 * It will not build without at least one trust domain that has at least one
 * authority (a CA certificate).
 *
 * The leaf must: carry exactly one URI SAN that is a workload SPIFFE ID, not be a
 * CA, allow digitalSignature and not keyCertSign or cRLSign (as in Python and Go),
 * be inside its validity window, and chain (through the intermediates the peer
 * sent) to an authority of the trust domain its own ID names. Node.js has already
 * checked the chain against the server's `ca` list when `socket.authorized` is
 * true; this adds the rule that the authority belongs to that trust domain.
 */
export class PeerSpiffe {
  private readonly anchors = new Map<string, crypto.X509Certificate[]>();

  /** @throws TypeError no trust domain, a bad name, or a domain with no CA certificate */
  constructor(options: PeerSpiffeOptions) {
    const bundles = options?.bundles;
    const entries =
      bundles instanceof Map ? Array.from(bundles.entries()) : bundles && typeof bundles === 'object' ? Object.entries(bundles) : [];
    if (entries.length === 0) throw new TypeError('PeerSpiffe needs a trust bundle for each trust domain it accepts');
    for (const [domain, list] of entries) {
      if (typeof domain !== 'string' || !TRUST_DOMAIN.test(domain)) {
        throw new TypeError('bundles must be keyed by SPIFFE trust domain names, such as example.org');
      }
      if (!Array.isArray(list) || list.length === 0) throw new TypeError(`the bundle for ${domain} holds no authority`);
      const certs = list.map(toCertificate);
      for (const cert of certs) if (!cert.ca) throw new TypeError(`an authority in the bundle for ${domain} is not a CA certificate`);
      this.anchors.set(domain, certs);
    }
  }

  /**
   * The SPIFFE ID of a certificate chain (DER, leaf first).
   * @throws SpiffeError `svid_malformed`, `spiffe_id_malformed`-as-malformed, `trust_domain_not_accepted`, `svid_untrusted`
   */
  fromChain(chain: readonly Uint8Array[], now: Date = new Date()): string {
    if (!Array.isArray(chain) || chain.length === 0 || !(chain[0] instanceof Uint8Array) || chain[0].length === 0) {
      throw new SpiffeError(REASON_SVID_MALFORMED);
    }
    const leafDer = chain[0];
    const { uris, ca, keyUsage } = certificateNames(leafDer);
    if (uris.length !== 1 || ca) throw new SpiffeError(REASON_SVID_MALFORMED);
    if (keyUsage === null || (keyUsage & KEY_USAGE_DIGITAL_SIGNATURE) === 0 || (keyUsage & KEY_USAGE_CERT_OR_CRL_SIGN) !== 0) {
      throw new SpiffeError(REASON_SVID_MALFORMED);
    }
    let id: SpiffeId;
    try {
      id = workloadId(uris[0]);
    } catch {
      throw new SpiffeError(REASON_SVID_MALFORMED);
    }
    const anchors = this.anchors.get(id.trustDomain);
    if (!anchors) throw new SpiffeError(REASON_TRUST_DOMAIN);
    let leaf: crypto.X509Certificate;
    let sent: crypto.X509Certificate[];
    try {
      leaf = new crypto.X509Certificate(Buffer.from(leafDer));
      sent = chain.slice(1).map((der) => new crypto.X509Certificate(Buffer.from(der)));
    } catch {
      throw new SpiffeError(REASON_SVID_MALFORMED);
    }
    if (now.getTime() < Date.parse(leaf.validFrom)) throw new SpiffeError(REASON_SVID_NOT_YET_VALID);
    if (now.getTime() > Date.parse(leaf.validTo)) throw new SpiffeError(REASON_SVID_EXPIRED);
    let current = leaf;
    for (let depth = 0; depth <= MAX_CHAIN_DEPTH; depth++) {
      for (const anchor of anchors) {
        if (validAt(anchor, now) && current.checkIssued(anchor) && current.verify(anchor.publicKey)) return idText(id);
      }
      const next = sent.find((c) => c !== current && c.ca && validAt(c, now) && current.checkIssued(c) && current.verify(c.publicKey));
      if (!next) break;
      current = next;
    }
    throw new SpiffeError(REASON_SVID_UNTRUSTED);
  }

  /**
   * The SPIFFE ID of the client on a Node.js TLS socket (`req.socket` of an `https`
   * server made with `requestCert: true`). It reads the certificate only when
   * `socket.authorized` is `true`, the TLS layer's own verdict that the chain verified.
   * Anything else is refused, and no header is ever read.
   * @throws SpiffeError `svid_untrusted` for a socket that is not an authorized TLS socket, else as {@link PeerSpiffe.fromChain}
   */
  fromSocket(socket: TlsSocketLike | null | undefined, now: Date = new Date()): string {
    if (!socket || socket.encrypted !== true || socket.authorized !== true || typeof socket.getPeerCertificate !== 'function') {
      throw new SpiffeError(REASON_SVID_UNTRUSTED);
    }
    let certificate = socket.getPeerCertificate(true) as DetailedCertificate | null | undefined;
    const chain: Uint8Array[] = [];
    for (let i = 0; certificate && i <= MAX_CHAIN_DEPTH; i++) {
      if (!certificate.raw || certificate.raw.length === 0) break;
      chain.push(certificate.raw);
      const issuer: DetailedCertificate | undefined = certificate.issuerCertificate;
      if (!issuer || issuer === certificate) break;
      certificate = issuer;
    }
    if (chain.length === 0) throw new SpiffeError(REASON_SVID_MALFORMED);
    return this.fromChain(chain, now);
  }

  /** {@link PeerSpiffe.fromSocket}, but `undefined` instead of throwing. For adapters. */
  tryFromSocket(socket: TlsSocketLike | null | undefined, now: Date = new Date()): string | undefined {
    try {
      return this.fromSocket(socket, now);
    } catch {
      return undefined;
    }
  }
}

interface DetailedCertificate {
  raw?: Uint8Array;
  issuerCertificate?: DetailedCertificate;
}

/** What this module reads from a Node.js `tls.TLSSocket`. */
export interface TlsSocketLike {
  encrypted?: boolean;
  authorized?: boolean;
  getPeerCertificate?: (detailed?: boolean) => { raw?: Uint8Array } | null | undefined;
}

/** The SPIFFE ID of a certificate chain (DER, leaf first, or one leaf), checked as {@link PeerSpiffe.fromChain}. */
export function peerSpiffeIdFromCertificate(chain: Uint8Array | readonly Uint8Array[], options: PeerSpiffeOptions): string {
  return new PeerSpiffe(options).fromChain(chain instanceof Uint8Array ? [chain] : chain);
}

/** The SPIFFE ID of the client on a Node.js TLS socket, checked as {@link PeerSpiffe.fromSocket}. */
export function peerSpiffeIdFromSocket(socket: TlsSocketLike | null | undefined, options: PeerSpiffeOptions): string {
  return new PeerSpiffe(options).fromSocket(socket);
}

// ---------------------------------------------------------------------------
// The binding credential
// ---------------------------------------------------------------------------

export interface BindingSigner {
  did: string;
  verificationMethod: string;
  /** The Ed25519 private key, or give `sign`. */
  privateKey?: crypto.KeyObject;
  /** Signs the 64-byte signing input without exposing the key. */
  sign?: (signingInput: Uint8Array) => Uint8Array;
}

export interface IssueBindingOptions {
  validSeconds?: number;
  now?: Date;
  credentialId?: string;
}

/**
 * Sign a binding between an agent's DID and a SPIFFE ID: "I am this agent,
 * and I run as this workload". The caller has checked the SPIFFE ID (its SVID
 * is current and the right workload); this does not fetch or check an SVID.
 *
 * @throws SpiffeError the SPIFFE ID is malformed
 * @throws RangeError `validSeconds` is outside 1 second to 30 days
 */
export function issueBinding(
  signer: BindingSigner,
  spiffeId: string,
  options: IssueBindingOptions = {},
): Record<string, unknown> {
  const validSeconds = options.validSeconds ?? DEFAULT_BINDING_SECONDS;
  if (!Number.isInteger(validSeconds) || validSeconds <= 0) {
    throw new RangeError('validSeconds must be a whole number of seconds greater than zero');
  }
  if (validSeconds > MAX_BINDING_SECONDS) throw new RangeError('validSeconds must be at most 30 days');
  if (!signer.privateKey && !signer.sign) throw new TypeError('the signer holds no key and no signing backend');
  const id = workloadId(spiffeId);
  const moment = options.now ?? new Date();
  const issued = new Date(Math.floor(moment.getTime() / 1000) * 1000);
  const credential: Record<string, unknown> = {
    '@context': [VC_CONTEXT_V2, VOUCH_CONTEXT_V1],
    type: ['VerifiableCredential', BINDING_TYPE],
    id: options.credentialId ?? `urn:uuid:${randomUUID()}`,
    issuer: signer.did,
    validFrom: formatProtocolTime(issued),
    validUntil: formatProtocolTime(new Date(issued.getTime() + validSeconds * 1000)),
    credentialSubject: { id: signer.did, spiffeId: idText(id), trustDomain: id.trustDomain },
  };
  credential.proof = buildProof(credential, {
    privateKey: signer.privateKey,
    sign: signer.sign,
    verificationMethod: signer.verificationMethod,
    created: issued,
  });
  return credential;
}

export interface BindingCheck {
  valid: boolean;
  reason?: string;
  did?: string;
  spiffeId?: string;
  validUntil?: string;
}

type Obj = Record<string, unknown>;

function bindingFields(binding: unknown): { did: string; spiffeId: string; validFrom: string; validUntil: string } {
  if (!binding || typeof binding !== 'object' || Array.isArray(binding)) throw new SpiffeError(REASON_BINDING_MALFORMED);
  const b = binding as Obj;
  const types = b.type;
  if (!Array.isArray(types) || !types.includes(BINDING_TYPE) || !types.includes('VerifiableCredential')) {
    throw new SpiffeError(REASON_BINDING_MALFORMED);
  }
  let issuer = b.issuer;
  if (issuer && typeof issuer === 'object' && !Array.isArray(issuer)) issuer = (issuer as Obj).id;
  const subject = b.credentialSubject;
  if (typeof issuer !== 'string' || !issuer.startsWith('did:')) throw new SpiffeError(REASON_BINDING_MALFORMED);
  if (!subject || typeof subject !== 'object' || Array.isArray(subject)) throw new SpiffeError(REASON_BINDING_MALFORMED);
  const s = subject as Obj;
  // A binding is the agent speaking for itself.
  if (s.id !== issuer) throw new SpiffeError(REASON_BINDING_WRONG_AGENT);
  let id: SpiffeId;
  try {
    id = workloadId(s.spiffeId);
  } catch {
    throw new SpiffeError(REASON_BINDING_MALFORMED);
  }
  if (s.trustDomain !== id.trustDomain) throw new SpiffeError(REASON_BINDING_MALFORMED);
  const validFrom = b.validFrom;
  const validUntil = b.validUntil;
  if (!isProtocolTime(validFrom) || !isProtocolTime(validUntil)) throw new SpiffeError(REASON_BINDING_MALFORMED);
  const proof = b.proof;
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) throw new SpiffeError(REASON_BINDING_MALFORMED);
  const vm = (proof as Obj).verificationMethod;
  if ((proof as Obj).proofPurpose !== 'assertionMethod' || typeof vm !== 'string' || vm.split('#', 1)[0] !== issuer) {
    throw new SpiffeError(REASON_BINDING_MALFORMED);
  }
  return { did: issuer, spiffeId: idText(id), validFrom: validFrom as string, validUntil: validUntil as string };
}

function bindingKey(did: string, publicKey: crypto.KeyObject | undefined, resolver: KeyResolver | undefined): crypto.KeyObject {
  let candidate: crypto.KeyObject | null | undefined = publicKey;
  if (!candidate && resolver) {
    try {
      candidate = resolver(did);
    } catch {
      throw new SpiffeError(REASON_BINDING_KEY_UNRESOLVED);
    }
  }
  if (candidate) {
    if (!(candidate instanceof crypto.KeyObject) || candidate.asymmetricKeyType !== 'ed25519') {
      throw new SpiffeError(REASON_BINDING_KEY_UNRESOLVED);
    }
    if (did.startsWith('did:key:')) {
      // A did:key carries its key: another key cannot speak for it.
      let own: crypto.KeyObject;
      try {
        own = ed25519KeyFromDidKey(did);
      } catch {
        throw new SpiffeError(REASON_BINDING_SIGNATURE);
      }
      const a = ed25519RawPublicKey(own);
      const b = ed25519RawPublicKey(candidate);
      if (!a || !b || Buffer.compare(Buffer.from(a), Buffer.from(b)) !== 0) throw new SpiffeError(REASON_BINDING_SIGNATURE);
    }
    return candidate;
  }
  try {
    return ed25519KeyFromDidKey(did);
  } catch {
    throw new SpiffeError(REASON_BINDING_KEY_UNRESOLVED);
  }
}

/** `did -> Ed25519 public key`, or null when unknown. */
export type KeyResolver = (did: string) => crypto.KeyObject | null | undefined;

export interface VerifyBindingOptions {
  publicKey?: crypto.KeyObject;
  keyResolver?: KeyResolver;
  trustDomains?: Iterable<string>;
  now?: Date;
  clockSkewSeconds?: number;
  maxLifetimeSeconds?: number;
  /** False checks the shape and signature only (the window is checked later). */
  checkWindow?: boolean;
}

/**
 * Verify a `VouchSpiffeBinding`. Checks, in order (the first failure wins):
 * its shape, the issuer's key, the signature, the lifetime cap, the window,
 * the accepted trust domains. `reason` is a fixed code when not valid.
 */
export function verifyBinding(binding: unknown, options: VerifyBindingOptions = {}): BindingCheck {
  let fields: ReturnType<typeof bindingFields>;
  try {
    fields = bindingFields(binding);
  } catch (error) {
    if (error instanceof SpiffeError) return { valid: false, reason: error.reason };
    throw error;
  }
  const { did, spiffeId, validFrom, validUntil } = fields;
  const shown = { did, spiffeId, validUntil };
  try {
    const key = bindingKey(did, options.publicKey, options.keyResolver);
    let ok: boolean;
    try {
      ok = verifyProof(binding as Obj, key);
    } catch {
      ok = false;
    }
    if (!ok) throw new SpiffeError(REASON_BINDING_SIGNATURE);
    const seconds = (parseProtocolTime(validUntil).getTime() - parseProtocolTime(validFrom).getTime()) / 1000;
    if (seconds <= 0 || seconds > (options.maxLifetimeSeconds ?? MAX_BINDING_SECONDS)) {
      throw new SpiffeError(REASON_BINDING_TOO_LONG);
    }
    if (options.checkWindow !== false) {
      const state = windowState(options.now ?? new Date(), validFrom, validUntil, options.clockSkewSeconds ?? 30);
      if (state === 'expired') throw new SpiffeError(REASON_BINDING_EXPIRED);
      if (state !== 'ok') throw new SpiffeError(REASON_BINDING_NOT_YET_VALID);
    }
    const accepted = acceptedDomains(options.trustDomains);
    if (accepted !== null && !accepted.has(parseSpiffeId(spiffeId).trustDomain)) {
      throw new SpiffeError(REASON_TRUST_DOMAIN);
    }
  } catch (error) {
    if (error instanceof SpiffeError) return { valid: false, reason: error.reason, ...shown };
    throw error;
  }
  return { valid: true, ...shown };
}

// ---------------------------------------------------------------------------
// The guard option
// ---------------------------------------------------------------------------

export interface SpiffeBindingsOptions {
  /** When given, the only trust domains accepted, for the peer and the bindings. */
  trustDomains?: Iterable<string>;
  keyResolver?: KeyResolver;
  /** Also accept a binding that comes with the call, verified at that moment. Off by default. */
  acceptPresented?: boolean;
  clockSkewSeconds?: number;
  maxLifetimeSeconds?: number;
}

interface Kept {
  validFrom: string;
  validUntil: string;
  spiffeId: string;
}

/**
 * The bindings a guard accepts, and the check it runs with them. Give it to
 * `new Guard(policy, { spiffe })` and pass the caller's mTLS peer SPIFFE ID on
 * each call (`peerSpiffeId`). After the credential verifies, the guard also
 * requires a valid binding, signed by the credential's verified issuer, that
 * names exactly that SPIFFE ID. Otherwise it refuses with `untrusted issuer`
 * and one of the fixed `DETAIL_` texts.
 */
export class SpiffeBindings {
  private readonly trust: Set<string> | null;
  private readonly resolver?: KeyResolver;
  private readonly acceptPresented: boolean;
  private readonly skew: number;
  private readonly max: number;
  private readonly byDid = new Map<string, Kept[]>();

  /** @throws SpiffeError a binding given here does not verify */
  constructor(bindings: Iterable<unknown> = [], options: SpiffeBindingsOptions = {}) {
    this.trust = acceptedDomains(options.trustDomains);
    this.resolver = options.keyResolver;
    this.acceptPresented = options.acceptPresented === true;
    this.skew = checkClockSkew(options.clockSkewSeconds ?? 30);
    this.max = options.maxLifetimeSeconds ?? MAX_BINDING_SECONDS;
    for (const binding of bindings) this.add(binding);
  }

  /** Verify a binding's shape and signature and keep it. Its window is checked at each call. */
  add(binding: unknown): BindingCheck {
    const check = verifyBinding(binding, {
      keyResolver: this.resolver,
      trustDomains: this.trust ?? undefined,
      maxLifetimeSeconds: this.max,
      checkWindow: false,
    });
    if (!check.valid) throw new SpiffeError(check.reason ?? REASON_BINDING_MALFORMED);
    const b = binding as Obj;
    const list = this.byDid.get(check.did as string) ?? [];
    list.push({ validFrom: b.validFrom as string, validUntil: b.validUntil as string, spiffeId: check.spiffeId as string });
    this.byDid.set(check.did as string, list);
    return check;
  }

  /** The SPIFFE IDs kept for `did` (valid now or not). */
  spiffeIds(did: string): string[] {
    return (this.byDid.get(did) ?? []).map((k) => k.spiffeId);
  }

  /**
   * `undefined` when `peerSpiffeId` is bound to `did`, else the fixed detail
   * of the refusal. `postQuantum`: the issuer's credentials must carry a
   * post-quantum proof; a binding carries the Ed25519 proof alone, so then
   * only a binding configured here counts.
   */
  refusal(
    did: string,
    peerSpiffeId: string | undefined | null,
    options: { now?: Date; presented?: unknown; postQuantum?: boolean } = {},
  ): string | undefined {
    if (!peerSpiffeId) return DETAIL_NO_PEER;
    let peer: string;
    try {
      peer = idText(workloadId(peerSpiffeId));
    } catch {
      return DETAIL_PEER_MALFORMED;
    }
    if (this.trust !== null && !this.trust.has(parseSpiffeId(peer).trustDomain)) return DETAIL_TRUST_DOMAIN;
    const moment = options.now ?? new Date();
    const kept = this.byDid.get(did) ?? [];
    const bound = kept
      .filter((k) => windowState(moment, k.validFrom, k.validUntil, this.skew) === 'ok')
      .map((k) => k.spiffeId);
    let stale = kept.length > 0 && bound.length === 0;
    const presented = options.presented;
    if (presented !== undefined && presented !== null && this.acceptPresented) {
      if (!options.postQuantum) {
        const check = verifyBinding(presented, {
          keyResolver: this.resolver,
          trustDomains: this.trust ?? undefined,
          now: moment,
          clockSkewSeconds: this.skew,
          maxLifetimeSeconds: this.max,
        });
        if (check.valid && check.did === did && check.spiffeId !== undefined) bound.push(check.spiffeId);
        else stale = true;
      } else {
        stale = true;
      }
    }
    if (bound.includes(peer)) return undefined;
    if (bound.length > 0) return DETAIL_MISMATCH;
    return stale ? DETAIL_BINDING_INVALID : DETAIL_NO_BINDING;
  }
}

/** SHA-256 (hex) of a binding's canonical form, for logs and history. */
export function bindingDigest(binding: Record<string, unknown>): string {
  return crypto.createHash('sha256').update(canonicalize(binding)).digest('hex');
}
