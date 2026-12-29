/**
 * The SPIFFE bridge for Node.js: a SPIFFE ID read from an mTLS peer, a signed
 * binding between an agent's DID and its SPIFFE ID, and the check a guard
 * runs with them. Mirrors `vouch.identity.spiffe` (Python) and
 * `go-sidecar/spiffe`, with the same reason codes and the same binding bytes
 * (the shared vector is `test-vectors/spiffe/binding.json`).
 *
 * Reading the peer: Node's TLS layer checks the client's chain against the
 * `ca` you give `tls.createServer` (with `requestCert: true`). {@link PeerSpiffe}
 * reads the certificate only when Node reports it as verified, and then walks
 * the chain the peer sent itself, up to an authority of the trust domain the
 * leaf's own SPIFFE ID names, with the rules Python and Go apply (the shared
 * vector is `test-vectors/spiffe/svid-chains.json`). So a certificate authority
 * of one trust domain cannot mint IDs for another.
 *
 * What this module does not do: fetch an SVID from the SPIFFE Workload API
 * (no maintained Node.js library exists, and this package adds no
 * dependencies).
 *
 * Usage (see `examples/spiffe-peer-guard.ts` for one that runs):
 * ```ts
 * import { SpiffeBindings, issueBinding, peerSpiffeIdFromSocket } from '@vouch-protocol-official/sdk';
 *
 * const binding = issueBinding(
 *   { did, verificationMethod: signerVerificationMethod(did), privateKey, mldsaSecretKey },
 *   'spiffe://example.org/ns/prod/sa/agent',
 * );
 * const bindings = new SpiffeBindings([binding], { trustDomains: ['example.org'] });
 * // per request, on a tls server with requestCert: true and the bundle as `ca`
 * const peer = peerSpiffeIdFromSocket(req.socket, { bundles: { 'example.org': [bundlePem] } });
 * ```
 */

import * as crypto from 'crypto';
import { randomUUID } from 'crypto';

import { buildProof, ed25519RawPublicKey, proofBoundToIssuer, verifyProof } from './data-integrity';
import {
  buildProofSet,
  EDDSA_CRYPTOSUITE_ID,
  isMlDsaCryptosuite,
  SLHDSA128_CRYPTOSUITE_ID,
  verifyDualProof,
} from './data-integrity-hybrid';
import { ed25519KeyFromDidKey } from './did-resolve';
import { canonicalize } from './jcs';
import { decode as decodeMultikey, MLDSA_ALGORITHMS, mldsaAlgorithmOfLength } from './multikey';
import { pathAsFound, pathAsWritten } from './paths';
import { requiresPostQuantum, signsPostQuantum } from './pq-defaults';
import { expandHome, readRegularFile } from './readfile';
import {
  formatProtocolTime,
  isProtocolTime,
  parseProtocolTime,
  parseProtocolTimeNs,
  windowState,
  checkClockSkew,
} from './timefmt';
import { showableDid } from './verifier';

export const BINDING_TYPE = 'VouchSpiffeBinding';
export const DEFAULT_BINDING_SECONDS = 24 * 3600;
export const MAX_BINDING_SECONDS = 30 * 24 * 3600;

export const REASON_SPIFFE_ID_MALFORMED = 'spiffe_id_malformed';
export const REASON_SVID_MALFORMED = 'svid_malformed';
export const REASON_SVID_EXPIRED = 'svid_expired';
export const REASON_SVID_NOT_YET_VALID = 'svid_not_yet_valid';
export const REASON_SVID_UNTRUSTED = 'svid_untrusted';
export const REASON_SVID_UNAVAILABLE = 'svid_unavailable';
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

/**
 * A SPIFFE ID, SVID or binding was refused. `reason` is a fixed code.
 *
 * @example
 * ```ts
 * import { parseSpiffeId, SpiffeError } from '@vouch-protocol-official/sdk';
 *
 * try {
 *   parseSpiffeId('https://example.org/agent');
 * } catch (e) {
 *   if (e instanceof SpiffeError) console.log(e.reason); // spiffe_id_malformed
 * }
 * ```
 */
export class SpiffeError extends Error {
  readonly reason: string;
  /** `about` says which one it was about, when there are several. */
  constructor(reason: string, about?: string) {
    super(about === undefined ? reason : `${reason} (${about})`);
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
 *
 * @example
 * ```ts
 * import { parseSpiffeId } from '@vouch-protocol-official/sdk';
 *
 * const id = parseSpiffeId('spiffe://example.org/agents/billing');
 * console.log(id.trustDomain, id.path); // example.org /agents/billing
 * ```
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

const EKU_OID = Uint8Array.from([0x55, 0x1d, 0x25]); // 2.5.29.37
const NAME_CONSTRAINTS_OID = Uint8Array.from([0x55, 0x1d, 0x1e]); // 2.5.29.30
const AKI_OID = Uint8Array.from([0x55, 0x1d, 0x23]); // 2.5.29.35
const SKI_OID = Uint8Array.from([0x55, 0x1d, 0x0e]); // 2.5.29.14

const TAG_DNS = 0x82;
const TAG_URI = 0x86;
const TAG_EMAIL = 0x81;
const TAG_IP = 0x87;

/** One name constraint: a kind of name (its GeneralName tag) and its text. */
interface Subtree {
  tag: number;
  value: string;
}

/** What this module reads from one certificate's DER. */
interface CertInfo {
  uris: string[];
  dns: string[];
  /** The GeneralName tags present in the subject alternative name. */
  sanTags: Set<number>;
  /** BasicConstraints, or null when the extension is absent. */
  basic: { ca: boolean; pathLen: number | null } | null;
  /** The first byte of the KeyUsage bit string, or null when absent. */
  keyUsage: number | null;
  permitted: Subtree[] | null;
  excluded: Subtree[] | null;
  /** True when the NameConstraints extension is marked critical. */
  nameConstraintsCritical: boolean;
  /** True when a critical extension is not one this module reads. */
  unhandledCritical: boolean;
}

// The GeneralName tags a name constraint may be based on (RFC 5280).
const GENERAL_NAME_TAGS = new Set([0xa0, 0x81, 0x82, 0xa3, 0xa4, 0xa5, 0x86, 0x87, 0x88]);

/**
 * One GeneralSubtrees list. Strict, as Python's `cryptography` is: the list is not
 * empty, each subtree has a known kind of base name, a `minimum` is zero, and a
 * `maximum` is not allowed (RFC 5280 4.2.1.10).
 */
function readSubtrees(der: Uint8Array, container: Tlv): Subtree[] {
  const out: Subtree[] = [];
  for (const tree of children(der, container)) {
    if (tree.tag !== 0x30) throw new SpiffeError(REASON_SVID_MALFORMED);
    const [base, ...rest] = children(der, tree);
    if (!base || !GENERAL_NAME_TAGS.has(base.tag)) throw new SpiffeError(REASON_SVID_MALFORMED);
    for (const extra of rest) {
      // [0] minimum must be zero; [1] maximum must be absent.
      if (extra.tag === 0x80 && extra.end - extra.start === 1 && der[extra.start] === 0) continue;
      throw new SpiffeError(REASON_SVID_MALFORMED);
    }
    out.push({ tag: base.tag, value: Buffer.from(der.subarray(base.start, base.end)).toString('latin1') });
  }
  if (out.length === 0) throw new SpiffeError(REASON_SVID_MALFORMED);
  return out;
}

/** Read the parts of a certificate this module checks, from its DER. */
function certificateInfo(der: Uint8Array): CertInfo {
  const cert = readTlv(der, 0, der.length);
  if (cert.tag !== 0x30 || cert.end !== der.length) throw new SpiffeError(REASON_SVID_MALFORMED);
  const tbsItem = children(der, cert)[0];
  if (!tbsItem || tbsItem.tag !== 0x30) throw new SpiffeError(REASON_SVID_MALFORMED);
  const info: CertInfo = {
    uris: [],
    dns: [],
    sanTags: new Set(),
    basic: null,
    keyUsage: null,
    permitted: null,
    excluded: null,
    nameConstraintsCritical: false,
    unhandledCritical: false,
  };
  const seen = new Set<string>();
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
      // A BOOLEAN is exactly one byte long.
      if (parts.length === 3 && (parts[1].tag !== 0x01 || parts[1].end - parts[1].start !== 1)) throw new SpiffeError(REASON_SVID_MALFORMED);
      const critical = parts.length === 3 && der[parts[1].start] !== 0;
      const oidKey = Buffer.from(der.subarray(oid.start, oid.end)).toString('hex');
      if (seen.has(oidKey)) throw new SpiffeError(REASON_SVID_MALFORMED); // an extension twice
      seen.add(oidKey);
      if (sameBytes(der, oid, SAN_OID)) {
        const names = readTlv(der, value.start, value.end);
        if (names.tag !== 0x30 || names.end !== value.end) throw new SpiffeError(REASON_SVID_MALFORMED);
        for (const name of children(der, names)) {
          info.sanTags.add(name.tag);
          if (name.tag !== TAG_URI && name.tag !== TAG_DNS) continue;
          const bytes = der.subarray(name.start, name.end);
          for (const b of bytes) if (b < 0x21 || b > 0x7e) throw new SpiffeError(REASON_SVID_MALFORMED);
          (name.tag === TAG_URI ? info.uris : info.dns).push(Buffer.from(bytes).toString('latin1'));
        }
      } else if (sameBytes(der, oid, KEY_USAGE_OID)) {
        const bits = readTlv(der, value.start, value.end);
        // BIT STRING: an unused-bits byte, then the first byte holds digitalSignature (0x80), keyCertSign (0x04), cRLSign (0x02).
        if (bits.tag !== 0x03 || bits.end !== value.end || bits.end - bits.start < 2) throw new SpiffeError(REASON_SVID_MALFORMED);
        info.keyUsage = der[bits.start + 1];
      } else if (sameBytes(der, oid, BASIC_CONSTRAINTS_OID)) {
        const body = readTlv(der, value.start, value.end);
        if (body.tag !== 0x30 || body.end !== value.end) throw new SpiffeError(REASON_SVID_MALFORMED);
        let ca = false;
        let pathLen: number | null = null;
        for (const item of children(der, body)) {
          if (item.tag === 0x01) {
            if (item.end - item.start !== 1) throw new SpiffeError(REASON_SVID_MALFORMED);
            ca = der[item.start] !== 0;
          }
          else if (item.tag === 0x02) {
            if (item.end - item.start < 1 || item.end - item.start > 4 || (der[item.start] & 0x80) !== 0) throw new SpiffeError(REASON_SVID_MALFORMED);
            pathLen = 0;
            for (let i = item.start; i < item.end; i++) pathLen = pathLen * 256 + der[i];
          }
        }
        info.basic = { ca, pathLen };
      } else if (sameBytes(der, oid, NAME_CONSTRAINTS_OID)) {
        info.nameConstraintsCritical = critical;
        const body = readTlv(der, value.start, value.end);
        if (body.tag !== 0x30 || body.end !== value.end) throw new SpiffeError(REASON_SVID_MALFORMED);
        for (const item of children(der, body)) {
          if (item.tag === 0xa0 && info.permitted === null) info.permitted = readSubtrees(der, item);
          else if (item.tag === 0xa1 && info.excluded === null) info.excluded = readSubtrees(der, item);
          else throw new SpiffeError(REASON_SVID_MALFORMED);
        }
      } else if (critical && !sameBytes(der, oid, EKU_OID) && !sameBytes(der, oid, AKI_OID) && !sameBytes(der, oid, SKI_OID)) {
        // A critical extension this module does not read (a policy extension, say).
        info.unhandledCritical = true;
      }
    }
  }
  return info;
}

/** RFC 5280 domain matching: `example.org` covers itself and its subdomains, `.example.org` only its subdomains. */
function domainFits(host: string, constraint: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, '');
  const c = constraint.toLowerCase();
  if (c === '') return true;
  if (c.startsWith('.')) return h.endsWith(c) && h.length > c.length;
  return h === c || h.endsWith(`.${c}`);
}

/**
 * True when the leaf's URI host (its trust domain) and DNS names fit a signer's
 * name constraints. An IP address or email address constraint refuses the chain
 * when the leaf carries a name of that kind, whatever the constraint says. A
 * constraint on any other kind of name (a directory name, an otherName, a
 * registeredID) is one this module does not understand: in a critical extension
 * it refuses the chain, in a non-critical one it is ignored (RFC 5280 4.2). As in
 * Python and Go.
 */
function fitsNameConstraints(leaf: CertInfo, leafHost: string, signer: CertInfo): boolean {
  for (const [subtrees, permitted] of [
    [signer.permitted, true],
    [signer.excluded, false],
  ] as const) {
    if (!subtrees || subtrees.length === 0) continue;
    const byKind = new Map<number, string[]>();
    for (const tree of subtrees) {
      if (tree.tag !== TAG_URI && tree.tag !== TAG_DNS) {
        if (tree.tag === TAG_IP || tree.tag === TAG_EMAIL) {
          if (leaf.sanTags.has(tree.tag)) return false;
        } else if (signer.nameConstraintsCritical) {
          return false;
        }
        continue;
      }
      byKind.set(tree.tag, [...(byKind.get(tree.tag) ?? []), tree.value]);
    }
    for (const [tag, constraints] of byKind) {
      const names = tag === TAG_URI ? [leafHost] : leaf.dns;
      for (const host of names) {
        // An empty name, or one with a trailing dot, cannot be placed in a subtree: refuse (as Python and Go do).
        if (!host || host.endsWith('.')) return false;
        if (constraints.some((c) => domainFits(host, c)) !== permitted) return false;
      }
    }
  }
  return true;
}

const KEY_CERT_SIGN = 0x04;

/**
 * True when every certificate in `path` (the signers above the leaf, nearest
 * first, ending at the trust anchor) may sign the chain below it: each is a CA
 * (BasicConstraints present, ca true), allows keyCertSign when it has a key
 * usage, has a pathLenConstraint at least the number of CAs between it and the
 * leaf, carries no critical extension this module cannot read, and has name
 * constraints the leaf's names fit. The same rules as Python's `_may_sign_for`.
 */
function maySignFor(path: readonly CertInfo[], leaf: CertInfo, leafHost: string): boolean {
  for (let below = 0; below < path.length; below++) {
    const signer = path[below];
    if (!signer.basic || !signer.basic.ca) return false;
    if (signer.basic.pathLen !== null && below > signer.basic.pathLen) return false;
    if (signer.keyUsage !== null && (signer.keyUsage & KEY_CERT_SIGN) === 0) return false;
    if (signer.unhandledCritical) return false;
    if (!fitsNameConstraints(leaf, leafHost, signer)) return false;
  }
  return true;
}

/** A trust bundle's authority: a PEM string, DER bytes or a certificate. */
export type BundleCertificate = string | Uint8Array | crypto.X509Certificate;

export interface PeerSpiffeOptions {
  /**
   * The trust bundle of each trust domain you accept: `{ 'example.org': 'workspaces-ca.pem' }`,
   * a PEM file that is read once, or the certificates themselves in a list. A Map works too. Required. A leaf is accepted only when it chains to an authority of the
   * trust domain its own SPIFFE ID names, so a certificate authority of one domain (or a
   * federated partner) cannot mint IDs for another.
   */
  bundles: ReadonlyMap<string, string | readonly BundleCertificate[]> | Readonly<Record<string, string | readonly BundleCertificate[]>>;
}

/** The most of a bundle file that is read: far more than the authorities of one trust domain take. */
const MAX_BUNDLE_BYTES = 8 * 1024 * 1024;

/** The certificates in the PEM file `named`, or in PEM text given as it is. */
function bundleFile(domain: string, named: string): string[] {
  let text = named;
  if (!named.includes('-----BEGIN')) {
    try {
      text = readRegularFile(pathAsFound(expandHome(named)), MAX_BUNDLE_BYTES).toString('latin1');
    } catch (error) {
      const why = (error as NodeJS.ErrnoException).code ?? (error as Error).message;
      throw new TypeError(`the bundle for ${domain} cannot be read (${why})`);
    }
  }
  return text.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
}

/** The most certificates between a leaf and a bundle remembered for one trust domain. */
const MAX_BETWEEN = 32;

function toCertificate(value: BundleCertificate): crypto.X509Certificate {
  try {
    return value instanceof crypto.X509Certificate ? value : new crypto.X509Certificate(typeof value === 'string' ? value : Buffer.from(value));
  } catch {
    throw new TypeError('a bundle authority must be a PEM or DER certificate');
  }
}

const MAX_CHAIN_DEPTH = 8;
/** The most signature checks one chain may cost. */
const MAX_SIGNATURE_CHECKS = 64;

/** A certificate's subject and public key: what makes two certificates the same signer. */
function identity(cert: crypto.X509Certificate): string {
  const key = cert.publicKey.export({ type: 'spki', format: 'der' });
  return `${cert.subject}\n${Buffer.from(key).toString('hex')}`;
}
const KEY_USAGE_DIGITAL_SIGNATURE = 0x80;
const KEY_USAGE_CERT_OR_CRL_SIGN = 0x04 | 0x02;

interface Entry {
  cert: crypto.X509Certificate;
  info: CertInfo;
}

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
 *
 * @example
 * ```ts
 * import * as tls from 'node:tls';
 * import { PeerSpiffe } from '@vouch-protocol-official/sdk';
 *
 * // A TLS server that asks every caller for a client certificate. `bundlePem`
 * // is the trust bundle (CA certificates) of the trust domain you accept.
 * function serve(bundlePem: string, key: string, cert: string): tls.Server {
 *   const peer = new PeerSpiffe({ bundles: { 'example.org': [bundlePem] } });
 *   return tls.createServer({ requestCert: true, ca: bundlePem, key, cert }, (socket) => {
 *     socket.end(peer.fromSocket(socket)); // e.g. spiffe://example.org/agent
 *   });
 * }
 * ```
 */
export class PeerSpiffe {
  private readonly anchors = new Map<string, Entry[]>();
  /**
   * The certificates between a leaf and the bundle that were on a checked path, for each trust domain. A
   * connection that resumes an earlier TLS session shows the leaf alone, so these are tried for it.
   */
  private readonly between = new Map<string, Map<string, Entry>>();

  /** @throws TypeError no trust domain, a bad name, or a domain with no CA certificate */
  constructor(options: PeerSpiffeOptions) {
    const bundles = options?.bundles;
    const entries =
      bundles instanceof Map ? Array.from(bundles.entries()) : bundles && typeof bundles === 'object' ? Object.entries(bundles) : [];
    if (entries.length === 0) throw new TypeError('PeerSpiffe needs a trust bundle for each trust domain it accepts');
    for (const [domain, given] of entries) {
      if (typeof domain !== 'string' || !TRUST_DOMAIN.test(domain)) {
        throw new TypeError('bundles must be keyed by SPIFFE trust domain names, such as example.org');
      }
      const list = typeof given === 'string' ? bundleFile(domain, given) : given;
      if (!Array.isArray(list) || list.length === 0) throw new TypeError(`the bundle for ${domain} holds no authority`);
      const certs = list.map(toCertificate);
      for (const cert of certs) if (!cert.ca) throw new TypeError(`an authority in the bundle for ${domain} is not a CA certificate`);
      this.anchors.set(domain, certs.map((cert) => ({ cert, info: certificateInfo(new Uint8Array(cert.raw)) })));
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
    // A leaf, up to MAX_CHAIN_DEPTH intermediates and a root: a longer chain is not one to search.
    if (chain.length > MAX_CHAIN_DEPTH + 1) throw new SpiffeError(REASON_SVID_MALFORMED);
    const leafDer = chain[0];
    const info = certificateInfo(leafDer);
    if (info.uris.length !== 1 || info.basic?.ca === true) throw new SpiffeError(REASON_SVID_MALFORMED);
    // The leaf's key signs the TLS handshake (digitalSignature) and signs nothing else.
    if (info.keyUsage === null || (info.keyUsage & KEY_USAGE_DIGITAL_SIGNATURE) === 0) throw new SpiffeError(REASON_SVID_MALFORMED);
    let id: SpiffeId;
    try {
      id = workloadId(info.uris[0]);
    } catch {
      throw new SpiffeError(REASON_SVID_MALFORMED);
    }
    const anchors = this.anchors.get(id.trustDomain);
    if (!anchors) throw new SpiffeError(REASON_TRUST_DOMAIN);
    let leaf: crypto.X509Certificate;
    let sent: Entry[];
    try {
      leaf = new crypto.X509Certificate(Buffer.from(leafDer));
      // Each certificate once: a copy (same bytes) or a re-issue (same subject, public key and issuer) adds no new path.
      const seenCerts = new Set<string>();
      sent = [];
      for (const der of chain.slice(1)) {
        const cert = new crypto.X509Certificate(Buffer.from(der));
        const entry = { cert, info: certificateInfo(der) };
        // The issuer is part of it: one key certified by two CAs (cross-signing) is two paths.
        const key = `${identity(cert)}\n${cert.issuer}`;
        const bytes = crypto.createHash('sha256').update(der).digest('hex');
        if (seenCerts.has(key) || seenCerts.has(bytes)) continue;
        seenCerts.add(key);
        seenCerts.add(bytes);
        sent.push(entry);
      }
    } catch (error) {
      if (error instanceof SpiffeError) throw error;
      throw new SpiffeError(REASON_SVID_MALFORMED);
    }
    if (now.getTime() < Date.parse(leaf.validFrom)) throw new SpiffeError(REASON_SVID_NOT_YET_VALID);
    if (now.getTime() > Date.parse(leaf.validTo)) throw new SpiffeError(REASON_SVID_EXPIRED);
    // The leaf may not sign certificates or lists, or carry a critical extension nobody read.
    if ((info.keyUsage & KEY_USAGE_CERT_OR_CRL_SIGN) !== 0 || info.unhandledCritical) throw new SpiffeError(REASON_SVID_UNTRUSTED);

    const known = this.between.get(id.trustDomain) ?? new Map<string, Entry>();
    const found =
      this.pathTo(leaf, info, id.trustDomain, sent, anchors, now) ??
      (chain.length === 1 ? this.pathTo(leaf, info, id.trustDomain, [...known.values()], anchors, now) : undefined);
    if (!found) throw new SpiffeError(REASON_SVID_UNTRUSTED);
    for (const entry of found) {
      // Checked again whenever it is used, so what is kept only saves asking for it.
      const key = entry.cert.fingerprint256;
      if (!known.has(key)) known.set(key, entry);
      if (known.size > MAX_BETWEEN) known.delete(known.keys().next().value as string);
    }
    this.between.set(id.trustDomain, known);
    return idText(id);
  }

  /** The certificates between `leaf` and an authority in `anchors` that sign it, nearest first, or `undefined`. */
  private pathTo(
    leaf: crypto.X509Certificate,
    info: CertInfo,
    trustDomain: string,
    signers: readonly Entry[],
    anchors: readonly Entry[],
    now: Date,
  ): Entry[] | undefined {
    // Depth-first over every certificate that could have issued the current one,
    // so a cross-signed intermediate tried first cannot hide a valid path.
    let budget = MAX_SIGNATURE_CHECKS;
    const issuedBy = (below: crypto.X509Certificate, signer: crypto.X509Certificate) => {
      if (!below.checkIssued(signer)) return false;
      // Signature checks are the cost of the search: stop after a fixed number of them.
      if (budget-- <= 0) return false;
      return below.verify(signer.publicKey);
    };
    const onPath = new Set<string>([identity(leaf)]);
    const search = (current: crypto.X509Certificate, path: Entry[]): Entry[] | undefined => {
      for (const anchor of anchors) {
        if (validAt(anchor.cert, now) && issuedBy(current, anchor.cert)) {
          if (maySignFor([...path, anchor].map((e) => e.info), info, trustDomain)) return path;
        }
      }
      if (path.length >= MAX_CHAIN_DEPTH) return undefined;
      for (const candidate of signers) {
        const key = identity(candidate.cert);
        if (onPath.has(key) || !candidate.info.basic?.ca || !validAt(candidate.cert, now)) continue;
        if (!issuedBy(current, candidate.cert)) continue;
        onPath.add(key);
        const found = search(candidate.cert, [...path, candidate]);
        onPath.delete(key);
        if (found) return found;
      }
      return undefined;
    };
    return search(leaf, []);
  }

  /**
   * The SPIFFE ID of the client on a Node.js TLS socket (`req.socket` of an `https`
   * server made with `requestCert: true`). It reads the certificate only when
   * `socket.authorized` is `true`, the TLS layer's own verdict that the chain verified.
   * Anything else is refused, and no header is ever read. The reasons are Python's
   * and Go's: no TLS or no client certificate is `svid_unavailable`, a certificate
   * the TLS layer did not verify is `svid_untrusted`.
   * @throws SpiffeError `svid_unavailable`, `svid_untrusted`, else as {@link PeerSpiffe.fromChain}
   */
  fromSocket(socket: TlsSocketLike | null | undefined, now: Date = new Date()): string {
    if (!socket || socket.encrypted !== true || typeof socket.getPeerCertificate !== 'function') {
      throw new SpiffeError(REASON_SVID_UNAVAILABLE);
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
    if (chain.length === 0) throw new SpiffeError(REASON_SVID_UNAVAILABLE);
    // A certificate is there, but Node's TLS layer did not verify it.
    if (socket.authorized !== true) throw new SpiffeError(REASON_SVID_UNTRUSTED);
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

/**
 * The SPIFFE ID of a certificate chain (DER, leaf first, or one leaf), checked as {@link PeerSpiffe.fromChain}.
 *
 * @example
 * ```ts
 * import { peerSpiffeIdFromCertificate } from '@vouch-protocol-official/sdk';
 *
 * // The DER certificates the peer sent, leaf first, and your trust bundle.
 * function callerOf(chain: Uint8Array[], bundlePem: string): string {
 *   return peerSpiffeIdFromCertificate(chain, { bundles: { 'example.org': [bundlePem] } });
 * }
 * ```
 */
export function peerSpiffeIdFromCertificate(chain: Uint8Array | readonly Uint8Array[], options: PeerSpiffeOptions): string {
  return new PeerSpiffe(options).fromChain(chain instanceof Uint8Array ? [chain] : chain);
}

/**
 * The SPIFFE ID of the client on a Node.js TLS socket, checked as {@link PeerSpiffe.fromSocket}.
 *
 * @example
 * ```ts
 * import * as tls from 'node:tls';
 * import { peerSpiffeIdFromSocket } from '@vouch-protocol-official/sdk';
 *
 * function serve(bundlePem: string, key: string, cert: string): tls.Server {
 *   return tls.createServer({ requestCert: true, ca: bundlePem, key, cert }, (socket) => {
 *     const spiffeId = peerSpiffeIdFromSocket(socket, { bundles: { 'example.org': [bundlePem] } });
 *     socket.end(spiffeId);
 *   });
 * }
 * ```
 */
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
  /** The ML-DSA secret key, for the second proof. Needed unless `postQuantum` is false. */
  mldsaSecretKey?: Uint8Array;
}

export interface IssueBindingOptions {
  validSeconds?: number;
  now?: Date;
  credentialId?: string;
  /**
   * Sign with the ML-DSA key too (default true): two proofs, Ed25519 and
   * ML-DSA. `false` signs with the Ed25519 key alone.
   */
  postQuantum?: boolean;
}

/**
 * Sign a binding between an agent's DID and a SPIFFE ID: "I am this agent,
 * and I run as this workload". The caller has checked the SPIFFE ID (its SVID
 * is current and the right workload); this does not fetch or check an SVID.
 *
 * The binding carries two proofs, Ed25519 and ML-DSA. `postQuantum: false`
 * signs the Ed25519 proof alone.
 *
 * @throws SpiffeError the SPIFFE ID is malformed
 * @throws RangeError `validSeconds` is outside 1 second to 30 days
 * @throws Error two proofs are asked for, and the signer has no ML-DSA key or
 *   no Ed25519 private key here
 *
 * @example
 * ```ts
 * import * as crypto from 'node:crypto';
 * import { generateMLDSAKeyPair, issueBinding } from '@vouch-protocol-official/sdk';
 *
 * const { privateKey } = crypto.generateKeyPairSync('ed25519');
 * const mldsaSecretKey = generateMLDSAKeyPair().secretKey;
 * const binding = issueBinding(
 *   { did: 'did:web:agent.example.org', verificationMethod: 'did:web:agent.example.org#key-1', privateKey, mldsaSecretKey },
 *   'spiffe://example.org/agents/billing',
 *   { validSeconds: 3600 },
 * );
 * console.log(binding.type);
 * ```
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
  const postQuantum = signsPostQuantum(options.postQuantum);
  const id = workloadId(spiffeId);
  if (postQuantum && !signer.privateKey) {
    throw new Error('the key of this signer is held elsewhere, so it signs with the Ed25519 key alone: sign with postQuantum: false');
  }
  if (postQuantum && !signer.mldsaSecretKey) {
    throw new Error('this signer holds no ML-DSA key: add mldsaSecretKey, or sign with postQuantum: false');
  }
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
  credential.proof = postQuantum
    ? buildProofSet(credential, {
        ed25519PrivateKey: signer.privateKey!,
        ed25519VerificationMethod: signer.verificationMethod,
        mldsaSecretKey: signer.mldsaSecretKey,
        created: issued,
      })
    : buildProof(credential, {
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
  // One Ed25519 proof, or a set of it and an ML-DSA proof, by the issuer.
  const proof = b.proof;
  const members: unknown[] = Array.isArray(proof) ? proof : [proof];
  const byIssuer = (one: unknown) =>
    !!one && typeof one === 'object' && !Array.isArray(one) && proofBoundToIssuer(one, issuer);
  if (!members.every(byIssuer) || (Array.isArray(proof) && !isProofSet(proof as Obj[]))) {
    throw new SpiffeError(REASON_BINDING_MALFORMED);
  }
  return { did: issuer, spiffeId: idText(id), validFrom: validFrom as string, validUntil: validUntil as string };
}

/**
 * Whether `proof` is a proof set: one Ed25519 proof, at most one ML-DSA proof
 * (of any level) and one SLH-DSA proof, at least one of those two, and no
 * other.
 */
function isProofSet(proof: Obj[]): boolean {
  const kinds: string[] = [];
  for (const one of proof) {
    const suite = one.cryptosuite;
    if (suite === EDDSA_CRYPTOSUITE_ID) kinds.push('eddsa');
    else if (isMlDsaCryptosuite(suite)) kinds.push('mldsa');
    else if (suite === SLHDSA128_CRYPTOSUITE_ID) kinds.push('slhdsa128');
    else return false;
  }
  return kinds.includes('eddsa') && kinds.length > 1 && new Set(kinds).size === kinds.length;
}

/** The raw ML-DSA key of `key` (raw bytes or a "u" Multikey), or undefined when none was given. */
function mldsaRaw(key: Uint8Array | string | undefined | null, name: string): Uint8Array | undefined {
  if (key === undefined || key === null) return undefined;
  if (key instanceof Uint8Array) {
    if (mldsaAlgorithmOfLength(key.length) !== undefined) return key;
  } else if (typeof key === 'string' && key.startsWith('u')) {
    try {
      const { algorithm, rawKey } = decodeMultikey(key);
      if ((MLDSA_ALGORITHMS as readonly string[]).includes(algorithm)) return rawKey;
    } catch {
      // Not a key: refused below.
    }
  }
  throw new TypeError(`${name} is not an ML-DSA public key`);
}

/** The proofs of a binding under the rule {@link verifyBinding} states. */
function proofsHold(binding: Obj, key: crypto.KeyObject, options: VerifyBindingOptions): boolean {
  const requirePostQuantum = requiresPostQuantum(options.requirePostQuantum);
  const mldsaKey = mldsaRaw(options.mldsaPublicKey, 'mldsaPublicKey');
  const proof = binding.proof;
  try {
    if (mldsaKey !== undefined) return Array.isArray(proof) && verifyDualProof(binding, key, mldsaKey);
    if (requirePostQuantum) return false;
    if (!Array.isArray(proof)) return verifyProof(binding, key);
    // Opted out, with no ML-DSA key to check: the set counts on its Ed25519
    // proof, as a grant in a chain does.
    const ed25519 = (proof as Obj[]).find((one) => one.cryptosuite === EDDSA_CRYPTOSUITE_ID);
    return verifyProof({ ...binding, proof: ed25519 }, key);
  } catch {
    return false;
  }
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
  /**
   * The agent's ML-DSA key, as you pin it (raw bytes or a "u" Multikey): a
   * did:key does not carry it. With it, both proofs must hold.
   */
  mldsaPublicKey?: Uint8Array | string;
  /**
   * The binding needs its ML-DSA proof (default true). `false` takes the
   * Ed25519 proof when no `mldsaPublicKey` is given.
   */
  requirePostQuantum?: boolean;
}

/**
 * Verify a `VouchSpiffeBinding`. Checks, in order (the first failure wins):
 * its shape, the issuer's key, the signatures, the lifetime cap, the window,
 * the accepted trust domains. `reason` is a fixed code when not valid.
 *
 * With `mldsaPublicKey`, the Ed25519 proof and the ML-DSA proof must both
 * hold. Without it, the binding is refused unless `requirePostQuantum` is
 * false, and then its Ed25519 proof is checked.
 *
 * @throws TypeError `mldsaPublicKey` is not an ML-DSA key
 *
 * @example
 * ```ts
 * import * as crypto from 'node:crypto';
 * import { generateMLDSAKeyPair, issueBinding, signerVerificationMethod, verifyBinding } from '@vouch-protocol-official/sdk';
 *
 * const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
 * const mldsa = generateMLDSAKeyPair();
 * const did = 'did:web:agent.example.org';
 * const binding = issueBinding(
 *   { did, verificationMethod: signerVerificationMethod(did), privateKey, mldsaSecretKey: mldsa.secretKey },
 *   'spiffe://example.org/agents/billing',
 * );
 * const check = verifyBinding(binding, { publicKey, mldsaPublicKey: mldsa.publicKey, trustDomains: ['example.org'] });
 * if (check.valid) console.log(check.did, 'runs as', check.spiffeId);
 * ```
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
    if (!proofsHold(binding as Obj, key, options)) throw new SpiffeError(REASON_BINDING_SIGNATURE);
    checkLifetime(validFrom, validUntil, options.maxLifetimeSeconds ?? MAX_BINDING_SECONDS);
    if (options.checkWindow !== false) {
      const state = windowState(options.now ?? new Date(), validFrom, validUntil, options.clockSkewSeconds ?? 30);
      if (state === 'expired') throw new SpiffeError(REASON_BINDING_EXPIRED);
      if (state !== 'ok') throw new SpiffeError(REASON_BINDING_NOT_YET_VALID);
    }
    checkDomain(spiffeId, acceptedDomains(options.trustDomains));
  } catch (error) {
    if (error instanceof SpiffeError) return { valid: false, reason: error.reason, ...shown };
    throw error;
  }
  return { valid: true, ...shown };
}

function checkLifetime(validFrom: string, validUntil: string, longest: number): void {
  const seconds = (parseProtocolTime(validUntil).getTime() - parseProtocolTime(validFrom).getTime()) / 1000;
  if (!(seconds > 0 && seconds <= longest)) throw new SpiffeError(REASON_BINDING_TOO_LONG);
}

function checkDomain(spiffeId: string, accepted: Set<string> | null): void {
  if (accepted !== null && !accepted.has(parseSpiffeId(spiffeId).trustDomain)) throw new SpiffeError(REASON_TRUST_DOMAIN);
}

// ---------------------------------------------------------------------------
// The guard option
// ---------------------------------------------------------------------------

export interface SpiffeBindingsOptions {
  /** When given, the only trust domains accepted, for the peer and the bindings. */
  trustDomains?: Iterable<string>;
  /**
   * `did -> public key`: a look-up of your own, to check bindings with its keys instead. A key it gives counts for
   * five minutes, and then it is asked again. While it gives no key, that agent's bindings do not count; it is
   * asked again at the agent's next call. (A did:key holds its own key. For one, an answer may only agree with
   * that key, and an error still refuses.)
   */
  keyResolver?: KeyResolver;
  /** Also accept a binding that comes with the call, verified at that moment. Off by default. */
  acceptPresented?: boolean;
  clockSkewSeconds?: number;
  maxLifetimeSeconds?: number;
}

/**
 * A binding a guard keeps. `checked`: the did:key it names signed it, which stays so. `asked`: when it was last
 * checked with an answer of the `keyResolver` (ms). One with neither is checked at the agent's call. `told`: the
 * reasons the log has given for it not counting.
 */
interface Kept {
  binding: unknown;
  validFrom: string;
  validUntil: string;
  spiffeId: string;
  checked: boolean;
  asked?: number;
  told: Set<string | undefined>;
  /** The ML-DSA key both its proofs last held under, so a call checked with that key does not check them again. */
  heldWith?: Uint8Array;
}

/** What a call asks of a binding: post-quantum of its agent, and the ML-DSA key the call was verified with. */
interface Rule {
  postQuantum: boolean;
  mldsaKey?: Uint8Array;
}

/** How long a key that a `keyResolver` gave counts before it is asked again (ms). */
const KEY_COUNTS_FOR = 5 * 60 * 1000;

/**
 * `resolver` for the length of one call: each key is looked up once, however many bindings the agent has. `only`:
 * the one agent to look up.
 */
function askedOnce(resolver: KeyResolver, only?: string): KeyResolver {
  const answers = new Map<string, { key?: ReturnType<KeyResolver>; error?: unknown }>();
  return (did) => {
    if (only !== undefined && did !== only) return null;
    let answer = answers.get(did);
    if (answer === undefined) {
      try {
        answer = { key: resolver(did) };
      } catch (error) {
        answer = { error };
      }
      answers.set(did, answer);
    }
    if ('error' in answer) throw answer.error;
    return answer.key as ReturnType<KeyResolver>;
  };
}

const MAX_BINDINGS_BYTES = 8 * 1024 * 1024;

function readBindings(file: string): string {
  const raw = readRegularFile(file, MAX_BINDINGS_BYTES);
  if (raw.length > MAX_BINDINGS_BYTES) throw new Error('it is too large');
  return raw.toString('utf8').replace(/^\uFEFF/, '');
}

/** The key a Multikey, or a did:key, holds. */
function keyOf(multikey: string | undefined): crypto.KeyObject | undefined {
  if (multikey === undefined) return undefined;
  try {
    return ed25519KeyFromDidKey(multikey.startsWith('did:key:') ? multikey : `did:key:${multikey}`);
  } catch {
    return undefined;
  }
}

/** The bindings in a file: a list of them, or one. */
function bindingsIn(text: string): unknown[] {
  let held: unknown;
  try {
    held = JSON.parse(text);
  } catch {
    throw new Error('it is not JSON');
  }
  if (Array.isArray(held)) return held;
  if (held !== null && typeof held === 'object') return [held];
  throw new Error('it holds no list of bindings');
}

/**
 * The bindings a guard accepts, and the check it runs with them. Give it to
 * `new Guard(policy, { spiffe })` and pass the caller's mTLS peer SPIFFE ID on
 * each call (`peerSpiffeId`). After the credential verifies, the guard also
 * requires a valid binding, signed by the credential's verified issuer, that
 * names exactly that SPIFFE ID. For a call verified with an ML-DSA key, both
 * proofs of the binding must hold. Otherwise it refuses with `untrusted issuer`
 * and one of the fixed `DETAIL_` texts.
 *
 * @example
 * ```ts
 * import * as crypto from 'node:crypto';
 * import { generateMLDSAKeyPair, issueBinding, signerVerificationMethod, SpiffeBindings } from '@vouch-protocol-official/sdk';
 *
 * const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
 * const mldsaSecretKey = generateMLDSAKeyPair().secretKey;
 * const did = 'did:web:agent.example.org';
 * const binding = issueBinding(
 *   { did, verificationMethod: signerVerificationMethod(did), privateKey, mldsaSecretKey },
 *   'spiffe://example.org/agents/billing',
 * );
 * const bindings = new SpiffeBindings([binding], {
 *   trustDomains: ['example.org'],
 *   keyResolver: (who) => (who === did ? publicKey : null),
 * });
 * console.log(bindings.spiffeIds(did)); // ['spiffe://example.org/agents/billing']
 * ```
 */
export class SpiffeBindings {
  private readonly trust: Set<string> | null;
  private readonly resolver?: KeyResolver;
  private readonly acceptPresented: boolean;
  private readonly skew: number;
  private readonly max: number;
  private readonly byDid = new Map<string, Kept[]>();
  private readonly file: string | undefined;
  /** What the file held when it was last read, and the text it was read from. */
  private read: { text: string; held: Map<string, Kept[]> } | undefined;
  private told: string | undefined;

  /**
   * @param bindings the file that holds them, such as `'bindings.json'` (what `vouch bind` writes), or the
   *   bindings themselves. A file is read again at every check, so a new binding counts at once and one
   *   that is taken out stops at once. For an agent that is not a did:key, the signature is checked when
   *   it calls, with the key its call was checked with.
   * @throws SpiffeError a binding given here does not verify. (While the program runs, one that does not
   *   verify is left out, the others go on counting, and the log names it.)
   * @throws Error the file cannot be read, or holds no list of bindings
   */
  constructor(bindings: string | Iterable<unknown> = [], options: SpiffeBindingsOptions = {}) {
    this.trust = acceptedDomains(options.trustDomains);
    this.resolver = options.keyResolver;
    this.acceptPresented = options.acceptPresented === true;
    this.skew = checkClockSkew(options.clockSkewSeconds ?? 30);
    this.max = options.maxLifetimeSeconds ?? MAX_BINDING_SECONDS;
    if (typeof bindings === 'string') {
      this.file = pathAsWritten(expandHome(bindings));
      const text = readBindings(this.file);
      const { held, wrong } = this.verified(bindingsIn(text), this.resolver && askedOnce(this.resolver));
      if (wrong.length > 0) throw wrong[0];
      this.read = { text, held };
      return;
    }
    for (const binding of bindings) this.add(binding);
  }

  /**
   * Verify a binding's shape and Ed25519 signature and keep it. Its ML-DSA proof is checked at each call, with the
   * key that call was checked with, and so is its window. The answer for
   * one whose agent is not a did:key says `binding_key_unresolved`: its signature is checked when that agent calls.
   */
  add(binding: unknown): BindingCheck {
    return this.addTo(this.byDid, binding, this.resolver);
  }

  private addTo(kept: Map<string, Kept[]>, binding: unknown, resolver?: KeyResolver): BindingCheck {
    const check = verifyBinding(binding, {
      keyResolver: resolver,
      trustDomains: this.trust ?? undefined,
      maxLifetimeSeconds: this.max,
      checkWindow: false,
      requirePostQuantum: false,
    });
    // A did:key holds its key. Any other key may be found later: a lookup that
    // fails now is made again when the agent calls.
    const waits =
      check.reason === REASON_BINDING_KEY_UNRESOLVED &&
      (this.resolver !== undefined || !check.did?.startsWith('did:key:'));
    if (!check.valid && !waits) throw new SpiffeError(check.reason ?? REASON_BINDING_MALFORMED);
    const { validFrom, validUntil } = binding as { validFrom: string; validUntil: string };
    if (waits) {
      // What takes no key is checked now.
      checkLifetime(validFrom, validUntil, this.max);
      checkDomain(check.spiffeId as string, this.trust);
    }
    const list = kept.get(check.did as string) ?? [];
    list.push({
      binding,
      validFrom,
      validUntil,
      spiffeId: check.spiffeId as string,
      checked: check.valid && this.resolver === undefined,
      asked: check.valid && resolver !== undefined ? Date.now() : undefined,
      told: new Set(),
    });
    kept.set(check.did as string, list);
    return check;
  }

  /**
   * The bindings that count, and why each other one does not. Without `resolver`, the key of an agent that is not
   * a did:key is looked up when that agent calls.
   */
  private verified(
    bindings: readonly unknown[],
    resolver?: KeyResolver,
  ): { held: Map<string, Kept[]>; wrong: SpiffeError[] } {
    const held = new Map<string, Kept[]>();
    const wrong: SpiffeError[] = [];
    bindings.forEach((binding, i) => {
      try {
        this.addTo(held, binding, resolver);
      } catch (error) {
        if (!(error instanceof SpiffeError)) throw error;
        const issuer = (binding as Obj | null)?.issuer;
        const by = showableDid(issuer) ? `, by ${issuer}` : '';
        wrong.push(new SpiffeError(error.reason, `number ${i + 1} in ${pathAsFound(this.file ?? '')}${by}`));
      }
    });
    return { held, wrong };
  }

  /**
   * Whether `kept` is signed by `did`, whose call was checked with `key`, under `rule`. The log says why not, once
   * for each reason.
   */
  private signed(
    kept: Kept,
    did: string,
    key: crypto.KeyObject | undefined,
    resolver: KeyResolver | undefined,
    moment: number,
    rule: Rule,
  ): boolean {
    const { mldsaKey } = rule;
    if (mldsaKey !== undefined || rule.postQuantum) {
      // Both proofs, the ML-DSA one under the key of this call.
      if (mldsaKey === undefined || !kept.heldWith || Buffer.compare(kept.heldWith, mldsaKey) !== 0) {
        kept.heldWith = undefined;
        return this.checkKept(kept, did, key, resolver, moment, rule);
      }
    }
    if (kept.checked) return true;
    if (kept.asked !== undefined && Math.abs(moment - kept.asked) <= KEY_COUNTS_FOR) return true;
    return this.checkKept(kept, did, key, resolver, moment, rule);
  }

  private checkKept(
    kept: Kept,
    did: string,
    key: crypto.KeyObject | undefined,
    resolver: KeyResolver | undefined,
    moment: number,
    rule: Rule,
  ): boolean {
    const check = verifyBinding(kept.binding, {
      publicKey: key,
      keyResolver: resolver,
      trustDomains: this.trust ?? undefined,
      maxLifetimeSeconds: this.max,
      checkWindow: false,
      mldsaPublicKey: rule.mldsaKey,
      requirePostQuantum: rule.postQuantum,
    });
    if (check.valid && rule.mldsaKey !== undefined) kept.heldWith = Uint8Array.from(rule.mldsaKey);
    // The agent's own key may change from call to call. The answer of your
    // keyResolver is kept for a while.
    kept.asked = check.valid && resolver !== undefined ? moment : undefined;
    if (check.valid) {
      kept.told.clear();
    } else if (!kept.told.has(check.reason)) {
      kept.told.add(check.reason);
      const by = showableDid(did) ? `, by ${did}` : '';
      const next = check.reason === REASON_BINDING_SIGNATURE ? '. If the agent has a new key, run vouch bind again' : '';
      // eslint-disable-next-line no-console
      console.error(`Vouch Protocol: a SPIFFE binding does not count: ${check.reason} (${kept.spiffeId}${by})${next}`);
    }
    return check.valid;
  }

  /** What is kept for `did` now. While the file cannot be used, nothing in it counts, and the log says why once. */
  private kept(did: string): Kept[] {
    const added = this.byDid.get(did) ?? [];
    if (this.file === undefined) return added;
    let why: string;
    try {
      const text = readBindings(this.file);
      if (this.read?.text !== text) {
        const { held, wrong } = this.verified(bindingsIn(text));
        this.read = { text, held };
        // eslint-disable-next-line no-console
        for (const one of wrong) console.error(`Vouch Protocol: a SPIFFE binding does not count: ${one.message}`);
      }
      this.told = undefined;
      return [...added, ...(this.read.held.get(did) ?? [])];
    } catch (error) {
      const { code, reason, message } = error as { code?: string; reason?: string; message?: string };
      why = code ?? reason ?? message ?? 'it cannot be read';
    }
    if (why !== this.told) {
      this.told = why;
      // eslint-disable-next-line no-console
      console.error(`Vouch Protocol: the file of SPIFFE bindings cannot be used, so none in it counts: ${why} (${pathAsFound(this.file)})`);
    }
    return added;
  }

  /** The SPIFFE IDs kept for `did` (valid now or not). */
  spiffeIds(did: string): string[] {
    return this.kept(did).map((k) => k.spiffeId);
  }

  /**
   * `undefined` when `peerSpiffeId` is bound to `did`, else the fixed detail
   * of the refusal. `issuerKey`: the key `did`'s call was checked with (a
   * Multikey); the binding of an agent that is not a did:key must be signed
   * with it. `postQuantum`: post-quantum is asked of the issuer (its call
   * carried such a proof, that key is pinned, or the policy requires one).
   * `issuerMldsaKey`: the ML-DSA key its call was checked with (raw bytes or a
   * "u" Multikey). A binding then counts with both proofs, the ML-DSA one
   * under that key, and one with the Ed25519 proof alone does not.
   */
  refusal(
    did: string,
    peerSpiffeId: string | undefined | null,
    options: {
      now?: Date;
      presented?: unknown;
      postQuantum?: boolean;
      issuerKey?: string;
      issuerMldsaKey?: Uint8Array | string;
    } = {},
  ): string | undefined {
    const { now } = options;
    return this.refusalUntil(did, peerSpiffeId, { ...options, clock: () => now ?? new Date() }).detail;
  }

  /**
   * @internal For the guard only. What `refusal` answers, and with a yes the
   * last moment the binding that counted still counts (its validUntil plus
   * the clock skew, in nanoseconds since the epoch). A binding counts only
   * while its window holds after its key was looked up: `clock` is read
   * again then.
   */
  refusalUntil(
    did: string,
    peerSpiffeId: string | undefined | null,
    options: {
      clock: () => Date;
      presented?: unknown;
      postQuantum?: boolean;
      issuerKey?: string;
      issuerMldsaKey?: Uint8Array | string;
    },
  ): { detail?: string; until?: bigint } {
    if (!peerSpiffeId) return { detail: DETAIL_NO_PEER };
    let peer: string;
    try {
      peer = idText(workloadId(peerSpiffeId));
    } catch {
      return { detail: DETAIL_PEER_MALFORMED };
    }
    if (this.trust !== null && !this.trust.has(parseSpiffeId(peer).trustDomain)) return { detail: DETAIL_TRUST_DOMAIN };
    const moment = options.clock();
    const key = this.resolver ? undefined : keyOf(options.issuerKey);
    const rule: Rule = {
      postQuantum: Boolean(options.postQuantum),
      mldsaKey: mldsaRaw(options.issuerMldsaKey, 'issuerMldsaKey'),
    };
    const resolver = this.resolver && askedOnce(this.resolver, did);
    const kept = this.kept(did);
    const current = kept.filter((k) => windowState(moment, k.validFrom, k.validUntil, this.skew) === 'ok');
    const bound: string[] = [];
    let matched: bigint | undefined;
    // The bindings that name this workspace come first: one of them is enough.
    for (const k of [...current.filter((c) => c.spiffeId === peer), ...current.filter((c) => c.spiffeId !== peer)]) {
      if (!this.signed(k, did, key, resolver, moment.getTime(), rule)) continue;
      if (!this.countsUntil(k.validUntil, options.clock())) continue;
      if (k.spiffeId === peer) return { until: this.lastMoment(k.validUntil) };
      bound.push(k.spiffeId);
    }
    let stale = kept.length > 0 && bound.length === 0;
    const presented = options.presented;
    if (presented !== undefined && presented !== null && this.acceptPresented) {
      const check = verifyBinding(presented, {
        publicKey: key,
        keyResolver: resolver,
        trustDomains: this.trust ?? undefined,
        now: moment,
        clockSkewSeconds: this.skew,
        maxLifetimeSeconds: this.max,
        mldsaPublicKey: rule.mldsaKey,
        requirePostQuantum: rule.postQuantum,
      });
      if (
        check.valid &&
        check.did === did &&
        check.spiffeId !== undefined &&
        check.validUntil !== undefined &&
        this.countsUntil(check.validUntil, options.clock())
      ) {
        bound.push(check.spiffeId);
        if (check.spiffeId === peer) matched = this.lastMoment(check.validUntil);
      } else {
        stale = true;
      }
    }
    if (bound.includes(peer)) return { until: matched };
    if (bound.length > 0) return { detail: DETAIL_MISMATCH };
    return { detail: stale ? DETAIL_BINDING_INVALID : DETAIL_NO_BINDING };
  }

  /** Whether a binding that ends at `validUntil` still counts at `now`, with this check's clock skew. */
  private countsUntil(validUntil: string, now: Date): boolean {
    return windowState(now, undefined, validUntil, this.skew) !== 'expired';
  }

  /** The last moment (nanoseconds since the epoch) a binding that ends at `validUntil` still counts. */
  private lastMoment(validUntil: string): bigint {
    return parseProtocolTimeNs(validUntil) + BigInt(this.skew) * 1_000_000_000n;
  }
}

/**
 * SHA-256 (hex) of a binding's canonical form, for logs and history.
 *
 * @example
 * ```ts
 * import * as crypto from 'node:crypto';
 * import { bindingDigest, issueBinding } from '@vouch-protocol-official/sdk';
 *
 * const { privateKey } = crypto.generateKeyPairSync('ed25519');
 * const binding = issueBinding(
 *   { did: 'did:web:agent.example.org', verificationMethod: 'did:web:agent.example.org#key-1', privateKey },
 *   'spiffe://example.org/agents/billing',
 *   { postQuantum: false },
 * );
 * console.log(bindingDigest(binding)); // hex SHA-256 of the canonical binding
 * ```
 */
export function bindingDigest(binding: Record<string, unknown>): string {
  return crypto.createHash('sha256').update(canonicalize(binding)).digest('hex');
}
